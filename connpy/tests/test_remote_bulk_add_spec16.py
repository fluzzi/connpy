from __future__ import annotations

import threading
from concurrent import futures
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml
from google.protobuf.empty_pb2 import Empty

from connpy.cli.import_export_handler import ImportExportHandler
from connpy.configfile import configfile
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, server, stubs
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.grpc_layer.utils import to_struct, to_value
from connpy.services.exceptions import ConnpyError, NodeNotFoundError
from connpy.services.provider import ServiceProvider


@contextmanager
def _running_grpc_server(servicer, *, interceptors=None):
    srv = grpc.server(
        futures.ThreadPoolExecutor(max_workers=8),
        interceptors=interceptors or [],
    )
    connpy_pb2_grpc.add_NodeServiceServicer_to_server(servicer, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    try:
        yield f"127.0.0.1:{port}"
    finally:
        srv.stop(0)


def _make_cli_app(nodes_service, *, case: bool = False):
    return SimpleNamespace(
        case=case,
        services=SimpleNamespace(nodes=nodes_service),
    )


def _sample_bulk_form():
    return {
        "ids": "n1,n2",
        "location": "",
        "host": "10.0.0.1,10.0.0.2",
        "protocol": "ssh",
        "port": "",
        "options": "",
        "logs": "",
        "tags": "",
        "jumphost": "",
        "user": "admin",
        "password": "",
        "fallback": "",
        "type": "connection",
    }


def _read_yaml(path: str) -> dict:
    with open(path, encoding="utf-8") as fp:
        return yaml.safe_load(fp)


def test_metadata_key_matches_between_server_and_stubs():
    assert server._BULK_ADDED_COUNT_META_KEY == "x-connpy-bulk-added-count"
    assert stubs._BULK_ADDED_COUNT_META_KEY == server._BULK_ADDED_COUNT_META_KEY


class TestRemoteBulkAddE2E:
    def test_plain_channel_bulk_add_returns_exact_count_and_persists(self, populated_config):
        servicer = server.NodeServicer(populated_config)
        with (
            _running_grpc_server(servicer) as target,
            grpc.insecure_channel(target) as channel,
        ):
            node_stub = stubs.NodeStub(channel, target)
            count = node_stub.bulk_add(
                ["p1", "p2", "p3"],
                ["10.1.0.1", "10.1.0.2", "10.1.0.3"],
                {"protocol": "ssh", "user": "admin"},
            )
            assert type(count) is int
            assert count == 3

            nodes = set(node_stub.list_nodes())
            assert {"p1", "p2", "p3"}.issubset(nodes)

        disk = _read_yaml(populated_config.file)
        assert {"p1", "p2", "p3"}.issubset(disk["connections"].keys())

    def test_authenticated_channel_counts_and_error_trailing_metadata(self, tmp_path):
        server_dir = tmp_path / "srv"
        server_dir.mkdir()
        fallback_cfg = configfile(
            conf=str(server_dir / "config.yaml"),
            key=str(server_dir / ".osk"),
        )
        fallback_provider = ServiceProvider(fallback_cfg, mode="local", enforce_context=False)
        registry = UserRegistry(str(server_dir))
        registry.user_service.create_user("alice", "secret-pass")
        alice_token = registry.user_service.generate_jwt("alice")

        servicer = server.NodeServicer(fallback_provider, registry=registry)
        interceptors = [server.AuthInterceptor(registry)]

        with (
            _running_grpc_server(servicer, interceptors=interceptors) as target,
            grpc.insecure_channel(target) as raw_channel,
        ):
            auth_channel = grpc.intercept_channel(
                raw_channel,
                stubs.AuthClientInterceptor(lambda: alice_token),
            )
            node_stub = stubs.NodeStub(auth_channel, target)

            # 1. Three new nodes -> exact 3
            added_3 = node_stub.bulk_add(
                ["a1", "a2", "a3"],
                ["10.2.0.1", "10.2.0.2", "10.2.0.3"],
                {"protocol": "ssh"},
            )
            assert type(added_3) is int
            assert added_3 == 3
            alice_provider = registry.get_provider("alice")
            assert {"a1", "a2", "a3"}.issubset(set(alice_provider.nodes.list_nodes()))
            assert fallback_provider.nodes.list_nodes() == []

            # 2. Mix of 2 existing + 1 new -> exact 1
            added_1 = node_stub.bulk_add(
                ["a1", "a2", "a4"],
                ["10.2.0.1", "10.2.0.2", "10.2.0.4"],
                {"protocol": "ssh"},
            )
            assert type(added_1) is int
            assert added_1 == 1

            # 3. All existing -> exact 0 (distinct from None)
            added_0_existing = node_stub.bulk_add(
                ["a1", "a2"],
                ["10.2.0.1", "10.2.0.2"],
                {"protocol": "ssh"},
            )
            assert type(added_0_existing) is int
            assert added_0_existing == 0

            # 4. All reserved names -> exact 0 (distinct from None)
            node_stub.set_reserved_names(["bulk", "run"])
            added_0_reserved = node_stub.bulk_add(
                ["bulk", "run"],
                ["10.2.0.10", "10.2.0.11"],
                {"protocol": "ssh"},
            )
            assert type(added_0_reserved) is int
            assert added_0_reserved == 0

            # 5. Missing parent folder -> ConnpyError on stub, no count metadata on raw RpcError
            before_nodes = list(alice_provider.nodes.list_nodes())
            with pytest.raises(ConnpyError, match="missingfolder"):
                node_stub.bulk_add(
                    ["bad1@missingfolder"],
                    ["10.2.0.99"],
                    {"protocol": "ssh"},
                )

            req = connpy_pb2.BulkRequest(
                ids=["bad1@missingfolder"],
                hosts=["10.2.0.99"],
                common_data=to_struct({"protocol": "ssh"}),
            )
            with pytest.raises(grpc.RpcError) as rpc_exc:
                node_stub.stub.bulk_add.with_call(req)

            trailing = rpc_exc.value.trailing_metadata() or ()
            assert all(
                k.lower() != stubs._BULK_ADDED_COUNT_META_KEY for k, _ in trailing
            )
            assert alice_provider.nodes.list_nodes() == before_nodes


class TestRemoteBulkAddConcurrency:
    def test_concurrent_overlapping_bulk_add_returns_exact_counts(self, populated_config):
        servicer = server.NodeServicer(populated_config)
        with (
            _running_grpc_server(servicer) as target,
            grpc.insecure_channel(target) as channel_a,
            grpc.insecure_channel(target) as channel_b,
        ):
            stub_a = stubs.NodeStub(channel_a, target)
            stub_b = stubs.NodeStub(channel_b, target)
            barrier = threading.Barrier(2)
            results: dict[str, int | None] = {}
            errors: list[BaseException] = []

            def worker(key: str, node_stub: stubs.NodeStub, ids: list[str], hosts: list[str]):
                try:
                    barrier.wait(timeout=5)
                    results[key] = node_stub.bulk_add(ids, hosts, {"protocol": "ssh"})
                except (
                    ConnpyError,
                    grpc.RpcError,
                    RuntimeError,
                    threading.BrokenBarrierError,
                    TypeError,
                    ValueError,
                ) as exc:
                    errors.append(exc)

            t_a = threading.Thread(
                target=worker,
                args=("a", stub_a, ["n1", "n2", "n3"], ["10.4.0.1", "10.4.0.2", "10.4.0.3"]),
            )
            t_b = threading.Thread(
                target=worker,
                args=("b", stub_b, ["n2", "n3", "n4"], ["10.4.0.2", "10.4.0.3", "10.4.0.4"]),
            )
            t_a.start()
            t_b.start()
            t_a.join(timeout=10)
            t_b.join(timeout=10)

            assert not errors
            assert set(results.keys()) == {"a", "b"}
            assert type(results["a"]) is int and results["a"] >= 0
            assert type(results["b"]) is int and results["b"] >= 0
            assert results["a"] + results["b"] == 4

        disk = _read_yaml(populated_config.file)
        assert {"n1", "n2", "n3", "n4"}.issubset(disk["connections"].keys())


class TestPostPersistFailureInjection:
    def test_server_generate_cache_failure_preserves_count_and_persistence(
        self,
        populated_config,
        monkeypatch,
    ):
        provider = ServiceProvider(populated_config, mode="local", enforce_context=False)
        servicer = server.NodeServicer(provider)
        monkeypatch.setattr(
            provider.nodes,
            "generate_cache",
            MagicMock(side_effect=OSError("disk full")),
        )

        with (
            _running_grpc_server(servicer) as target,
            grpc.insecure_channel(target) as channel,
        ):
            node_stub = stubs.NodeStub(channel, target)
            count = node_stub.bulk_add(
                ["g1", "g2"],
                ["10.5.0.1", "10.5.0.2"],
                {"protocol": "ssh"},
            )
            assert type(count) is int
            assert count == 2

        disk = _read_yaml(populated_config.file)
        assert {"g1", "g2"}.issubset(disk["connections"].keys())

    def test_server_set_trailing_metadata_failure_still_succeeds_and_persists(
        self,
        populated_config,
    ):
        provider = ServiceProvider(populated_config, mode="local", enforce_context=False)
        servicer = server.NodeServicer(provider)
        req = connpy_pb2.BulkRequest(
            ids=["m1", "m2"],
            hosts=["10.6.0.1", "10.6.0.2"],
            common_data=to_struct({"protocol": "ssh"}),
        )
        ctx = MagicMock()
        ctx.set_trailing_metadata.side_effect = RuntimeError("metadata error")

        resp = servicer.bulk_add(req, ctx)
        assert isinstance(resp, Empty)
        ctx.set_trailing_metadata.assert_called_once_with(
            ((server._BULK_ADDED_COUNT_META_KEY, "2"),)
        )
        ctx.abort.assert_not_called()

        disk = _read_yaml(populated_config.file)
        assert {"m1", "m2"}.issubset(disk["connections"].keys())

    def test_client_local_cache_sync_failure_preserves_returned_count(
        self,
        populated_config,
        monkeypatch,
    ):
        servicer = server.NodeServicer(populated_config)
        with (
            _running_grpc_server(servicer) as target,
            grpc.insecure_channel(target) as channel,
        ):
            node_stub = stubs.NodeStub(channel, target)
            monkeypatch.setattr(
                node_stub,
                "_trigger_local_cache_sync",
                MagicMock(side_effect=RuntimeError("cache sync failed")),
            )
            count = node_stub.bulk_add(
                ["s1", "s2"],
                ["10.7.0.1", "10.7.0.2"],
                {"protocol": "ssh"},
            )
            assert type(count) is int
            assert count == 2

        disk = _read_yaml(populated_config.file)
        assert {"s1", "s2"}.issubset(disk["connections"].keys())


class _LegacyNodeServicer(connpy_pb2_grpc.NodeServiceServicer):
    def bulk_add(self, request, context):
        return Empty()

    def list_nodes(self, request, context):
        return connpy_pb2.ValueResponse(data=to_value([]))

    def list_folders(self, request, context):
        return connpy_pb2.ValueResponse(data=to_value([]))

    def generate_cache(self, request, context):
        return Empty()


class TestLegacyServerCompatibility:
    def test_legacy_server_without_trailing_metadata_returns_none_and_cli_completes(self):
        with (
            _running_grpc_server(_LegacyNodeServicer()) as target,
            grpc.insecure_channel(target) as channel,
        ):
            node_stub = stubs.NodeStub(channel, target)
            assert node_stub.bulk_add(["old1"], ["10.8.0.1"], {"protocol": "ssh"}) is None

            handler = ImportExportHandler(_make_cli_app(node_stub))
            handler.forms = MagicMock()
            handler.forms.questions_bulk.return_value = _sample_bulk_form()

            with (
                patch("connpy.cli.import_export_handler.printer.success") as mock_success,
                patch("connpy.cli.import_export_handler.printer.info") as mock_info,
            ):
                handler.bulk(SimpleNamespace(file=None))
                mock_success.assert_called_once_with("Bulk add completed.")
                mock_info.assert_not_called()


class TestExtractBulkAddCountFailClosed:
    @pytest.mark.parametrize(
        ("trailing", "expected"),
        [
            ((("x-connpy-bulk-added-count", "0"),), 0),
            ((("x-connpy-bulk-added-count", "24"),), 24),
            ((("x-connpy-bulk-added-count", "9999999999"),), 9999999999),
            ((("X-Connpy-Bulk-Added-Count", "8"),), 8),
            ((("x-connpy-bulk-added-count", b"7"),), 7),
            ((("x-other", "ignored"), ("x-connpy-bulk-added-count", "4")), 4),
            (
                (
                    ("x-connpy-bulk-added-count", "3"),
                    ("X-Connpy-Bulk-Added-Count", b"3"),
                ),
                3,
            ),
        ],
    )
    def test_extract_bulk_add_count_valid_inputs(self, trailing, expected):
        call = MagicMock()
        call.trailing_metadata.return_value = trailing
        result = stubs.NodeStub._extract_bulk_add_count(call)
        assert type(result) is int
        assert result == expected

    @pytest.mark.parametrize(
        "trailing",
        [
            (),
            None,
            (("x-other", "1"),),
            (("x-connpy-bulk-added-count", ""),),
            (("x-connpy-bulk-added-count", b""),),
            (("x-connpy-bulk-added-count", " 3 "),),
            (("x-connpy-bulk-added-count", "3\n"),),
            (("x-connpy-bulk-added-count", "-1"),),
            (("x-connpy-bulk-added-count", "+1"),),
            (("x-connpy-bulk-added-count", "3.5"),),
            (("x-connpy-bulk-added-count", "abc"),),
            (("x-connpy-bulk-added-count", "\u0663"),),
            (("x-connpy-bulk-added-count", b"7\xff"),),
            (("x-connpy-bulk-added-count", b"\xd9\xa3"),),
            (("x-connpy-bulk-added-count", "9" * 11),),
            (("x-connpy-bulk-added-count", "9" * 5000),),
            (("x-connpy-bulk-added-count", 123),),
            (("x-connpy-bulk-added-count", True),),
            (("x-connpy-bulk-added-count", None),),
            (("x-connpy-bulk-added-count", bytearray(b"3")),),
            ((b"x-connpy-bulk-added-count", "3"),),
            ((None, "3"),),
            (
                ("x-connpy-bulk-added-count", "1"),
                ("x-connpy-bulk-added-count", "2"),
            ),
            (
                ("x-connpy-bulk-added-count", "3"),
                ("x-connpy-bulk-added-count", "bad"),
            ),
            123,
            [("only_one",)],
        ],
    )
    def test_extract_bulk_add_count_rejects_hostile_and_invalid_inputs(self, trailing):
        call = MagicMock()
        call.trailing_metadata.return_value = trailing
        assert stubs.NodeStub._extract_bulk_add_count(call) is None

    def test_extract_bulk_add_count_call_exceptions_and_bad_objects_return_none(self):
        raising_call = MagicMock()
        raising_call.trailing_metadata.side_effect = RuntimeError("metadata error")
        assert stubs.NodeStub._extract_bulk_add_count(raising_call) is None

        non_callable_call = SimpleNamespace(trailing_metadata=42)
        assert stubs.NodeStub._extract_bulk_add_count(non_callable_call) is None

        assert stubs.NodeStub._extract_bulk_add_count(None) is None


class TestNodeServicerBulkAddGuards:
    def test_servicer_emits_zero_metadata(self, populated_config):
        provider = ServiceProvider(populated_config, mode="local", enforce_context=False)
        servicer = server.NodeServicer(provider)
        ctx = MagicMock()
        req = connpy_pb2.BulkRequest(
            ids=["router1"],
            hosts=["10.0.0.1"],
            common_data=to_struct({"protocol": "ssh"}),
        )

        with patch.object(provider.nodes, "bulk_add", return_value=0):
            resp = servicer.bulk_add(req, ctx)

        assert isinstance(resp, Empty)
        ctx.set_trailing_metadata.assert_called_once_with(
            ((server._BULK_ADDED_COUNT_META_KEY, "0"),)
        )

    @pytest.mark.parametrize("bad_return", [None, True, False, -1, "3"])
    def test_servicer_skips_metadata_for_invalid_return_values(
        self,
        populated_config,
        bad_return,
    ):
        provider = ServiceProvider(populated_config, mode="local", enforce_context=False)
        servicer = server.NodeServicer(provider)
        ctx = MagicMock()
        req = connpy_pb2.BulkRequest(
            ids=["x1"],
            hosts=["10.0.0.1"],
            common_data=to_struct({"protocol": "ssh"}),
        )

        with patch.object(provider.nodes, "bulk_add", return_value=bad_return):
            resp = servicer.bulk_add(req, ctx)

        assert isinstance(resp, Empty)
        ctx.set_trailing_metadata.assert_not_called()

    def test_servicer_aborts_before_metadata_and_cache_on_service_error(
        self,
        populated_config,
    ):
        provider = ServiceProvider(populated_config, mode="local", enforce_context=False)
        servicer = server.NodeServicer(provider)
        ctx = MagicMock()
        ctx.abort.side_effect = grpc.RpcError()
        req = connpy_pb2.BulkRequest(
            ids=["x1@missing"],
            hosts=["10.0.0.1"],
            common_data=to_struct({"protocol": "ssh"}),
        )

        with (
            patch.object(
                provider.nodes,
                "bulk_add",
                side_effect=NodeNotFoundError("Folder '@missing' not found."),
            ),
            patch.object(provider.nodes, "generate_cache") as mock_gen_cache,
            pytest.raises(grpc.RpcError),
        ):
            servicer.bulk_add(req, ctx)

        ctx.abort.assert_called_once_with(
            grpc.StatusCode.INTERNAL,
            "Folder '@missing' not found.",
        )
        ctx.set_trailing_metadata.assert_not_called()
        mock_gen_cache.assert_not_called()


class TestMockStubCompatibility:
    def test_plain_magicmock_stub_uses_direct_call_and_returns_none(self):
        node_stub = stubs.NodeStub(MagicMock(), "localhost")
        mock_rpc = MagicMock()
        node_stub.stub.bulk_add = mock_rpc

        result = node_stub.bulk_add(["n1"], ["10.0.0.1"], {"protocol": "ssh"})

        assert result is None
        mock_rpc.assert_called_once()
        mock_rpc.with_call.assert_not_called()

    def test_spec_unary_unary_non_tuple_with_call_returns_none(self):
        node_stub = stubs.NodeStub(MagicMock(), "localhost")
        mock_rpc = MagicMock(spec=grpc.UnaryUnaryMultiCallable)
        node_stub.stub.bulk_add = mock_rpc

        result = node_stub.bulk_add(["n1"], ["10.0.0.1"], {"protocol": "ssh"})

        assert result is None
        mock_rpc.with_call.assert_called_once()

    def test_spec_unary_unary_tuple_with_call_extracts_count(self):
        node_stub = stubs.NodeStub(MagicMock(), "localhost")
        mock_rpc = MagicMock(spec=grpc.UnaryUnaryMultiCallable)
        mock_call = MagicMock()
        mock_call.trailing_metadata.return_value = (
            (stubs._BULK_ADDED_COUNT_META_KEY, "6"),
        )
        mock_rpc.with_call.return_value = (Empty(), mock_call)
        node_stub.stub.bulk_add = mock_rpc

        result = node_stub.bulk_add(["n1"], ["10.0.0.1"], {"protocol": "ssh"})

        assert type(result) is int
        assert result == 6


class TestImportExportHandlerBulkMatrix:
    @pytest.mark.parametrize(
        ("returned_count", "expected_method", "expected_msg"),
        [
            (5, "success", "Successfully added 5 nodes."),
            (0, "info", "0 nodes added"),
            (None, "success", "Bulk add completed."),
            (True, "success", "Bulk add completed."),
            (False, "success", "Bulk add completed."),
        ],
    )
    def test_cli_bulk_output_matrix(
        self,
        returned_count,
        expected_method,
        expected_msg,
    ):
        nodes_svc = MagicMock()
        nodes_svc.bulk_add.return_value = returned_count
        handler = ImportExportHandler(_make_cli_app(nodes_svc))
        handler.forms = MagicMock()
        handler.forms.questions_bulk.return_value = _sample_bulk_form()

        with (
            patch("connpy.cli.import_export_handler.printer.success") as mock_success,
            patch("connpy.cli.import_export_handler.printer.info") as mock_info,
        ):
            handler.bulk(SimpleNamespace(file=None))
            if expected_method == "success":
                mock_success.assert_called_once_with(expected_msg)
                mock_info.assert_not_called()
            else:
                mock_info.assert_called_once_with(expected_msg)
                mock_success.assert_not_called()

    def test_cli_bulk_connpy_error_prints_error_and_exits_1(self):
        nodes_svc = MagicMock()
        nodes_svc.bulk_add.side_effect = ConnpyError("Folder '@office' not found.")
        handler = ImportExportHandler(_make_cli_app(nodes_svc))
        handler.forms = MagicMock()
        handler.forms.questions_bulk.return_value = _sample_bulk_form()

        with (
            patch("connpy.cli.import_export_handler.printer.error") as mock_error,
            pytest.raises(SystemExit) as sys_exc,
        ):
            handler.bulk(SimpleNamespace(file=None))

        assert sys_exc.value.code == 1
        mock_error.assert_called_once_with("Folder '@office' not found.")

