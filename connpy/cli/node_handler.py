import inspect
import sys

import yaml

from .. import printer
from ..auth_token_store import _is_mock_obj, mask_cli_display_data
from ..secret_store import generate_node_unique_id, is_enc_v2_blob
from ..services.exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    SecretFormatSkewError,
)
from .help_text import get_instructions
from .helpers import choose


class NodeHandler:
    def __init__(self, app):
        self.app = app
        self._forms = None

    @property
    def forms(self):
        if self._forms is None:
            from .forms import Forms
            self._forms = Forms(self.app)
        return self._forms

    @forms.setter
    def forms(self, value):
        self._forms = value

    def _filter_exact_match(self, matches, query):
        if not query or len(matches) <= 1:
            return matches
        
        exact_matches = []
        for m in matches:
            if self.app.case:
                if m == query:
                    exact_matches.append(m)
            else:
                if m.lower() == query.lower():
                    exact_matches.append(m)
                    
        if len(exact_matches) == 1:
            return exact_matches
        return matches

    def dispatch(self, args):
        if not self.app.case and args.data != None:
            args.data = args.data.lower()
        actions = {"version": self.version, "connect": self.connect, "add": self.add, "del": self.delete, "mod": self.modify, "show": self.show}
        return actions.get(args.action)(args)

    def version(self, args):
        from .._version import __version__
        printer.info(f"Connpy {__version__}")

    def connect(self, args):
        if args.data == None:
            try:
                matches = self.app.services.nodes.list_nodes()
            except Exception as e:
                printer.error(f"Failed to list nodes: {e}")
                sys.exit(1)
                
            if len(matches) == 0:
                printer.warning("There are no nodes created")
                printer.info("try: connpy --help")
                sys.exit(9)
        else:
            try:
                matches = self.app.services.nodes.list_nodes(args.data)
                matches = self._filter_exact_match(matches, args.data)
            except Exception:
                matches = []

        if len(matches) == 0:
            printer.error(f"{args.data} not found")
            sys.exit(2)
        elif len(matches) > 1:
            matches[0] = choose(self.app, matches, "node", "connect")
            
        if matches[0] == None:
            sys.exit(7)
            
        try:
            connect_kwargs = {
                "sftp": args.sftp,
                "debug": args.debug,
                "logger": self.app._service_logger,
            }
            if getattr(args, "incognito", False) is True:
                connect_kwargs["incognito"] = True
            raw_hud = getattr(args, "hud", None)
            if type(raw_hud) is bool:
                connect_kwargs["hud"] = raw_hud
            self.app.services.nodes.connect_node(matches[0], **connect_kwargs)
        except (ConnpyError, ValueError) as e:
            printer.error(str(e))
            sys.exit(1)

    def delete(self, args):
        if args.data == None:
            printer.error("Missing argument node")
            sys.exit(3)
        
        is_folder = args.data.startswith("@")
        try:
            if is_folder:
                matches = self.app.services.nodes.list_folders(args.data)
            else:
                matches = self.app.services.nodes.list_nodes(args.data)
                matches = self._filter_exact_match(matches, args.data)
        except Exception:
            matches = []

        if len(matches) == 0:
            printer.error(f"{args.data} not found")
            sys.exit(2)

        printer.info(f"Removing: {matches}")
        import inquirer
        question = [inquirer.Confirm("delete", message="Are you sure you want to continue?")]
        confirm = inquirer.prompt(question)
        if confirm == None or not confirm["delete"]:
            sys.exit(7)

        try:
            for i, item in enumerate(matches):
                save_on_last = (i == len(matches) - 1)
                self.app.services.nodes.delete_node(item, is_folder=is_folder, save=save_on_last)
            
            if len(matches) == 1:
                printer.success(f"{matches[0]} deleted successfully")
            else:
                printer.success(f"{len(matches)} items deleted successfully")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)

    def add(self, args):
        try:
            args.data = self.app._type_node(args.data)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(3)
            
        if args.data == None:
            printer.error("Missing argument node")
            sys.exit(3)
            
        is_folder = args.data.startswith("@")
        try:
            if is_folder:
                uniques = self.app.services.nodes.explode_unique(args.data)
                if not uniques:
                    raise InvalidConfigurationError(f"Invalid folder {args.data}")
                self.app.services.nodes.validate_parent_folder(args.data, is_folder=True)
                self.app.services.nodes.add_node(args.data, {}, is_folder=True)
                printer.success(f"{args.data} added successfully")
            else:
                if args.data in self.app.nodes_list:
                    printer.error(f"Node '{args.data}' already exists.")
                    sys.exit(1)
                uniques = self.app.services.nodes.explode_unique(args.data)
                
                # Fast fail if parent folder does not exist
                self.app.services.nodes.validate_parent_folder(args.data)

                from rich.markdown import Markdown
                printer.console.print(Markdown(get_instructions()))

                new_node_data = self.forms.questions_nodes(args.data, uniques)
                if not new_node_data:
                    sys.exit(7)
                self.app.services.nodes.add_node(args.data, new_node_data)
                printer.success(f"{args.data} added successfully")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)

    def show(self, args):
        if args.data == None:
            printer.error("Missing argument node")
            sys.exit(3)
            
        try:
            matches = self.app.services.nodes.list_nodes(args.data)
            matches = self._filter_exact_match(matches, args.data)
        except Exception:
            matches = []

        if len(matches) == 0:
            printer.error(f"{args.data} not found")
            sys.exit(2)
        elif len(matches) > 1:
            matches[0] = choose(self.app, matches, "node", "show")
            
        if matches[0] == None:
            sys.exit(7)
            
        try:
            node = self.app.services.nodes.get_node_details(matches[0])
            masked_node = mask_cli_display_data(node)
            yaml_output = yaml.dump(masked_node, sort_keys=False, default_flow_style=False)
            printer.data(matches[0], yaml_output)
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)

    def modify(self, args):
        if args.data == None:
            printer.error("Missing argument node")
            sys.exit(3)
            
        try:
            matches = self.app.services.nodes.list_nodes(args.data)
            matches = self._filter_exact_match(matches, args.data)
        except Exception:
            matches = []
            
        if len(matches) == 0:
            printer.error(f"No connection found with filter: {args.data}")
            sys.exit(2)
            
        unique = matches[0] if len(matches) == 1 else None
        uniques = self.app.services.nodes.explode_unique(unique) if unique else {"id": None, "folder": None}
        
        printer.info(f"Editing: {matches}")
        node_details = {}
        for i in matches:
            node_details[i] = self.app.services.nodes.get_node_details(i)
            
        edits = self.forms.questions_edit()
        if edits == None:
            sys.exit(7)
            
        # Use first match as base for defaults if multiple matches exist
        base_unique = matches[0]
        base_uniques = self.app.services.nodes.explode_unique(base_unique)
        try:
            supports_defer = "defer_encryption" in inspect.signature(self.forms.questions_nodes).parameters
        except (TypeError, ValueError):
            supports_defer = False
        if supports_defer:
            updatenode = self.forms.questions_nodes(base_unique, base_uniques, edit=edits, defer_encryption=True)
        else:
            updatenode = self.forms.questions_nodes(base_unique, base_uniques, edit=edits)
        if not updatenode:
            sys.exit(7)

        def _is_v2_active() -> bool:
            cfg_svc = getattr(getattr(self.app, "services", None), "config_svc", None)
            if cfg_svc is not None and not _is_mock_obj(cfg_svc):
                fn = getattr(cfg_svc, "is_v2_security_active", None)
                if callable(fn) and not _is_mock_obj(fn):
                    res = fn()
                    if isinstance(res, bool):
                        return res
            return False

        def _seal_deferred_for_target(payload: dict, target_details: dict) -> dict:
            out = dict(payload)
            deferred = bool(out.pop("_deferred_secrets", False))
            raw_t_uid = target_details.get("unique_id") if isinstance(target_details, dict) else None
            raw_o_uid = out.get("unique_id")
            if isinstance(raw_t_uid, str) and raw_t_uid:
                target_uid = raw_t_uid
            elif isinstance(raw_o_uid, str) and raw_o_uid:
                target_uid = raw_o_uid
            else:
                target_uid = ""
            v2_active = _is_v2_active()
            if v2_active and not target_uid:
                target_uid = generate_node_unique_id()
            if target_uid:
                out["unique_id"] = target_uid
            if deferred and edits.get("password") and isinstance(out.get("password"), str) and out["password"] != "":
                if v2_active:
                    enc = self.app.services.config_svc.encrypt_password(
                        out["password"],
                        owner_scope=f"node:{target_uid}",
                        field_type="node.password",
                    )
                    if not is_enc_v2_blob(enc):
                        raise SecretFormatSkewError(
                            "Expected enc:v2 envelope in v2 mode, received legacy format"
                        )
                    out["password"] = enc
                else:
                    out["password"] = self.app.services.config_svc.encrypt_password(out["password"])
            return out

        try:
            if len(matches) == 1:
                sealed_one = _seal_deferred_for_target(updatenode, node_details[matches[0]])
                # Comparison for "Nothing to do"
                current = node_details[matches[0]].copy()
                current.update(uniques)
                current["type"] = "connection"
                if sorted(sealed_one.items()) == sorted(current.items()):
                    printer.info("Nothing to do here")
                    return
                self.app.services.nodes.update_node(matches[0], sealed_one)
                printer.success(f"{args.data} edited successfully")
            else:
                changed_items = []
                for k in matches:
                    updated_item = self.app.services.nodes.explode_unique(k)
                    updated_item["type"] = "connection"
                    updated_item.update(node_details[k])

                    this_item_changed = False
                    for key, should_edit in edits.items():
                        if should_edit:
                            this_item_changed = True
                            updated_item[key] = updatenode[key]

                    if updatenode.get("_deferred_secrets"):
                        updated_item["_deferred_secrets"] = True

                    if this_item_changed:
                        changed_items.append((k, _seal_deferred_for_target(updated_item, node_details[k])))
                
                editcount = len(changed_items)
                for i, (k, updated_item) in enumerate(changed_items):
                    save_on_last = (i == editcount - 1)
                    self.app.services.nodes.update_node(k, updated_item, save=save_on_last)
                
                if editcount == 0:
                    printer.info("Nothing to do here")
                else:
                    printer.success(f"{matches} edited successfully")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
