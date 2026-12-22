import pytest
from unittest.mock import MagicMock, patch, AsyncMock
import json
import asyncio

from connpy.ai import ai
from connpy.core import node

class DummyConfig:
    def __init__(self):
        self.config = {"ai": {"engineer_api_key": "test_key", "engineer_model": "test_model"}}
        self.defaultdir = "/tmp"

class MockAsyncIterator:
    def __init__(self, items):
        self.items = items
    def __aiter__(self):
        return self
    async def __anext__(self):
        if not self.items:
            raise StopAsyncIteration
        return self.items.pop(0)

@pytest.fixture
def mock_acompletion():
    # Patch acompletion inside connpy.ai.aask_copilot
    with patch('litellm.acompletion') as mock:
        yield mock

class MockDelta:
    def __init__(self, content):
        self.content = content

class MockChoice:
    def __init__(self, content):
        self.delta = MockDelta(content)

class MockChunk:
    def __init__(self, content):
        self.choices = [MockChoice(content)]

def test_aask_copilot_tool_call(mock_acompletion):
    agent = ai(DummyConfig())
    
    # acompletion is awaited and returns an async iterator
    async def mock_ac(*args, **kwargs):
        return MockAsyncIterator([
            MockChunk("<guide>Check the interfaces and running config.</guide>"),
            MockChunk("<commands>\nshow ip int br\nshow run\n</commands>"),
            MockChunk("<risk>low</risk>")
        ])
    
    mock_acompletion.side_effect = mock_ac
    
    async def run_test():
        return await agent.aask_copilot("Router#", "What do I do?")
    
    result = asyncio.run(run_test())
    
    if result["error"]:
        print(f"ERROR OCCURRED: {result['error']}")
    
    assert result["error"] is None
    assert result["guide"] == "Check the interfaces and running config."
    assert result["risk_level"] == "low"
    assert result["commands"] == ["show ip int br", "show run"]

def test_aask_copilot_fallback(mock_acompletion):
    agent = ai(DummyConfig())
    
    # Setup mock response for streaming
    class MockDelta:
        def __init__(self, content):
            self.content = content
            
    class MockChoice:
        def __init__(self, content):
            self.delta = MockDelta(content)
            
    class MockChunk:
        def __init__(self, content):
            self.choices = [MockChoice(content)]
            
    async def mock_ac(*args, **kwargs):
        return MockAsyncIterator([
            MockChunk("Here is some text response instead of tool call.")
        ])
    
    mock_acompletion.side_effect = mock_ac
    
    async def run_test():
        return await agent.aask_copilot("Router#", "What do I do?")
    
    result = asyncio.run(run_test())
    
    if result["error"]:
        print(f"ERROR OCCURRED: {result['error']}")
    
    assert result["error"] is None
    assert result["guide"] == "Here is some text response instead of tool call."
    assert result["risk_level"] == "low"

def test_logclean_ansi():
    c = node("test_node", "1.2.3.4")
    raw = "Router#\x1b[K\x1b[m show ip"
    clean = c._logclean(raw, var=True)
    assert "\x1b" not in clean

def test_ingress_task_interception():
    async def run_test():
        c = node("test_node", "1.2.3.4")
        c.mylog = MagicMock()
        c.mylog.getvalue.return_value = b"Some session log"
        c.unique = "test_node"
        c.host = "1.2.3.4"
        c.tags = {"os": "cisco_ios"}
        
        class MockStream:
            def __init__(self):
                self.data = [b"a", b"b", b"\x00", b"c", b""]
            async def read(self):
                if self.data:
                    return self.data.pop(0)
                return b""
            def setup(self, resize_callback):
                pass

        stream = MockStream()
        
        called_copilot = False
        async def mock_handler(buffer, node_info, s, child_fd):
            nonlocal called_copilot
            called_copilot = True
            assert buffer == "Some session log"
            assert node_info["os"] == "cisco_ios"
            
        c.child = MagicMock()
        c.child.child_fd = 123
        c.child.after = b""
        c.child.buffer = b""
        
        async def mock_ingress():
            while True:
                data = await stream.read()
                if not data:
                    break
                
                if mock_handler and b'\x00' in data:
                    buffer = c.mylog.getvalue().decode()
                    node_info = {"name": getattr(c, 'unique', 'unknown'), "host": getattr(c, 'host', 'unknown')}
                    if isinstance(getattr(c, 'tags', None), dict):
                        node_info["os"] = c.tags.get("os", "unknown")
                    await mock_handler(buffer, node_info, stream, c.child.child_fd)
                    continue
                    
        await mock_ingress()
        assert called_copilot
        
    asyncio.run(run_test())

def test_build_context_blocks_horizontal_scrolling():
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "RP/0/RP0/CPU0:xrd#"}
    part1 = 'RP/0/RP0/CPU0:xrd#s show interfaces * | inc "rate|is up|escr|test1|test2|test3|test4|test5|teest8|test7|t$'
    part2 = '|escr|test1|test2|test3|test4|test5|teest8|test7|te                                 s998"show interfaces * | inc "rate|is up|escr|test1|test2|test3|test4|test5|teest8|test7|$'
    
    # Test with \r (classic IOS)
    raw_bytes = (part1 + '\r' + part2).encode()
    cmd_byte_positions = [(0, None), (len(raw_bytes), None)]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    assert len(blocks) >= 1
    start, end, preview = blocks[0]
    assert "RP/0/RP0/CPU0:xrd# s show interfaces * | inc" in preview

def test_build_context_blocks_horizontal_scrolling_ansi():
    """Test with CSI cursor repositioning (\\x1B[1G) instead of raw \\r, as used by Cisco IOS XR."""
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "RP/0/RP0/CPU0:xrd#"}
    part1 = 'RP/0/RP0/CPU0:xrd#s show interfaces * | inc "rate|is up|escr|test1|test2|test3|test4|test5|teest8|test7|t'
    part2 = '$|escr|test1|test2|test3|test4|test5|teest8|test7|te                                 s998"show interfaces * | inc "rate|is up|escr|test1|test2|test3|test4|test5|teest8|test7|$'
    
    # Test with \x1B[1G (CSI Cursor Horizontal Absolute - IOS XR)
    raw_bytes = (part1 + '\x1b[1G' + part2).encode()
    cmd_byte_positions = [(0, None), (len(raw_bytes), None)]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    assert len(blocks) >= 1
    start, end, preview = blocks[0]
    assert "RP/0/RP0/CPU0:xrd# s show interfaces * | inc" in preview


def test_build_context_blocks_cancelled_command():
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "router#"}
    # Command 1: cancelled with Ctrl+C. Command 2: executed successfully.
    raw_bytes = b"router# show plat\x03\r\nrouter# show ver\r\nrouter# "
    
    # 0: initial boundary
    # 18: Ctrl+C pressed (ends Command 1, marked CANCELLED)
    # 36: Enter pressed (ends Command 2)
    cmd_byte_positions = [(0, None), (18, "CANCELLED"), (36, None)]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    
    # The cancelled command block (0 to 18) should NOT be registered as a VALID_CMD block.
    # The block for "show ver" should be registered (starting at 36, ending at current_prompt_pos).
    # Plus, the final block for "CURRENT CONTEXT".
    valid_blocks = [b for b in blocks if "CURRENT CONTEXT" not in b[2]]
    assert len(valid_blocks) == 1
    assert "show ver" in valid_blocks[0][2]
    assert "show plat" not in valid_blocks[0][2]


def test_copilot_range_mode_filtering():
    from connpy.cli.terminal_ui import CopilotInterface
    
    # We setup dummy raw_bytes with scrolling garbage in the middle:
    # 0 to 10: "show ip" (VALID_CMD)
    # 10 to 25: "some scrolling garbage we want to skip"
    # 25 to 35: "show run" (VALID_CMD)
    # 35 to 45: "current prompt" (final context block)
    raw_bytes = b"show ip    garbage_to_skip_here   show run   router#"
    
    blocks = [
        (0, 10, "router# show ip"),
        (25, 35, "router# show run"),
        (35, 45, "router#")
    ]
    
    # Mock Config
    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"
            
    interface = CopilotInterface(MockConfig())
    # Ensure default is RANGE mode
    interface.mode_range = 0
    interface.mode_single = 1
    interface.mode_lines = 2
    
    captured_buffer = None
    
    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        nonlocal captured_buffer
        captured_buffer = active_buffer
        return {"guide": "Ok", "commands": [], "risk_level": "low"}
        
    # Mock PromptSession.prompt_async to ask a question once then exit
    prompt_calls = 0
    async def mock_prompt_async(self, *args, **kwargs):
        nonlocal prompt_calls
        prompt_calls += 1
        if prompt_calls == 1:
            # Simulate pressing Ctrl+Up key twice to expand context range from 1 to 3 commands
            kb = kwargs.get('key_bindings')
            if kb:
                class DummyApp:
                    def invalidate(self): pass
                class DummyEvent:
                    app = DummyApp()
                
                # Find and invoke the 'c-up' handler twice
                for b in kb.bindings:
                    if any('up' in str(k).lower() for k in b.keys):
                        b.handler(DummyEvent())
                        b.handler(DummyEvent())
            return "how are interfaces looking?"
        else:
            raise KeyboardInterrupt
            
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        async def run():
            # Run session
            return await interface.run_session(
                raw_bytes=raw_bytes,
                node_info={"name": "test"},
                on_ai_call=mock_ai_call,
                blocks=blocks
            )
            
        asyncio.run(run())
        
    # In range mode: it should have concatenated the valid blocks
    # block[0] is raw_bytes[0:10] => b"show ip    "
    # block[1] is raw_bytes[25:35] => b"   show run"
    # block[2] is raw_bytes[35:45] => b"   router#"
    # Note: raw_bytes[10:25] (garbage) must be excluded!
    assert captured_buffer is not None
    assert "garbage_to_skip_here" not in captured_buffer
    assert "show ip" in captured_buffer
    assert "show run" in captured_buffer


def test_build_context_blocks_pager_scrolling_enter():
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "sixwind>"}
    raw_bytes = (
        b"sixwind> show configuration | less\r\n"
        b"line 1 of output\nline 2 of output\n\r"
        b"line 3 of output\nline 4 of output\n\r"
        b"line 5 of output\n(END)\x1b[?1049l\x1b[?47l\r\nsixwind> \r\n"
        b"sixwind> \r\n"
        b"sixwind> \r\n"
        b"sixwind> "
    )
    cmd_byte_positions = [
        (0, None),
        (36, None),
        (70, None),
        (105, None),
        (153, None),
        (164, None),
        (175, None),
        (186, None)
    ]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    
    valid_blocks = [b for b in blocks if "CURRENT CONTEXT" not in b[2]]
    assert len(valid_blocks) == 1
    assert "show configuration" in valid_blocks[0][2]
    assert valid_blocks[0][0] == 36
    assert valid_blocks[0][1] == 153


def test_build_context_blocks_pager_scrolling_space():
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "sixwind>"}
    raw_bytes = (
        b"sixwind> show configuration | less\r\n"
        b"line 1 of output\nline 2 of output\n "
        b"line 3 of output\nline 4 of output\n "
        b"line 5 of output\n(END)\x1b[?1049l\x1b[?47l\r\n"
        b"sixwind> \r\n"
        b"sixwind> \r\n"
        b"sixwind> \r\n"
        b"sixwind> "
    )
    cmd_byte_positions = [
        (0, None),
        (36, None),
        (144, None),
        (155, None),
        (166, None),
        (177, None)
    ]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    
    valid_blocks = [b for b in blocks if "CURRENT CONTEXT" not in b[2]]
    assert len(valid_blocks) == 1
    assert "show configuration" in valid_blocks[0][2]
    assert valid_blocks[0][0] == 36
    assert valid_blocks[0][1] == 155


def test_build_context_blocks_pager_scrolling_6wind_escapes():
    from connpy.services.ai_service import AIService
    svc = AIService(None)
    
    node_info = {"prompt": "6WIND-PE1>", "os": "6wind"}
    raw_bytes = (
        b"6WIND-PE1> show config running fullpath nodefault\r\n"
        b"line 1\r\n"
        b"line 2\r\n"
        b":\x1b[K\r\x1b[K/ vrf main interface gre gre2 mtu 8400\r\n"
        b":\x1b[K\x07\r\x1b[K\x1b[?1l\x1b>6WIND-PE1> \r\n"
        b"6WIND-PE1> \r\n"
        b"6WIND-PE1> "
    )
    cmd_byte_positions = [
        (0, None),
        (52, None),
        (136, None),
        (177, None),
        (177, None),
        (190, None),
        (203, None)
    ]
    
    blocks = svc.build_context_blocks(raw_bytes, cmd_byte_positions, node_info)
    
    valid_blocks = [b for b in blocks if "CURRENT CONTEXT" not in b[2]]
    assert len(valid_blocks) == 1
    assert "show config running" in valid_blocks[0][2]






def test_copilot_context_state_persistence():
    from connpy.cli.terminal_ui import CopilotInterface

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    session_state = {}
    interface = CopilotInterface(MockConfig(), session_state=session_state)
    
    raw_bytes = b"router# show ip\r\nrouter# show run\r\nrouter# "
    blocks = [
        (0, 15, "router# show ip"),
        (15, 30, "router# show run"),
        (30, 40, "router#")
    ]

    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "Ok", "commands": [], "risk_level": "low"}

    async def mock_prompt_async(self, *args, **kwargs):
        kb = kwargs.get('key_bindings')
        if kb:
            class DummyApp:
                def invalidate(self): pass
            class DummyEvent:
                app = DummyApp()
                current_buffer = type('Buf', (), {'text': ''})()

            # Trigger TAB key ('c-i' or 'tab') to switch mode from RANGE (0) to SINGLE (1)
            for b in kb.bindings:
                if any(k in ('c-i', 'tab') or 'tab' in str(k).lower() or 'c-i' in str(k).lower() for k in b.keys):
                    b.handler(DummyEvent())
                    break
        return "test question"

    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface.run_session(
            raw_bytes=raw_bytes,
            node_info={"name": "test"},
            on_ai_call=mock_ai_call,
            blocks=blocks
        ))

    assert interface.session_state.get('context_mode') == interface.mode_single
    assert interface.session_state.get('last_total_cmds') == len(blocks)


def test_copilot_range_mode_accumulation():
    from connpy.cli.terminal_ui import CopilotInterface

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    raw_bytes = b"router# cmd1\r\nrouter# cmd2\r\nrouter# cmd3\r\nrouter# "
    blocks = [
        (0, 10, "router# cmd1"),
        (10, 20, "router# cmd2"),
        (20, 30, "router# cmd3"),
        (30, 40, "router#")
    ]

    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "Ok", "commands": [], "risk_level": "low"}

    async def mock_prompt_async(self, *args, **kwargs):
        return "cancel"

    # Test 1: RANGE mode at default (saved_cmd = 1) -> stays 1 (does not expand)
    session_state_default = {'context_mode': 0, 'context_cmd': 1, 'last_total_cmds': 2}
    interface_default = CopilotInterface(MockConfig(), session_state=session_state_default)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_default.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_default.session_state.get('context_cmd') == 1

    # Test 2: RANGE mode at expanded (saved_cmd = 2 > 1) -> expands to 2 + 2 = 4
    session_state_expanded = {'context_mode': 0, 'context_cmd': 2, 'last_total_cmds': 2}
    interface_expanded = CopilotInterface(MockConfig(), session_state=session_state_expanded)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_expanded.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_expanded.session_state.get('context_cmd') == 4


def test_copilot_lines_mode_accumulation():
    from connpy.cli.terminal_ui import CopilotInterface

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    raw_bytes = ("line\n" * 130).encode()
    blocks = [(0, 10, "router#")]

    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "Ok", "commands": [], "risk_level": "low"}

    async def mock_prompt_async(self, *args, **kwargs):
        return "cancel"

    # Test 1: LINES mode at default 50 lines -> stays 50
    session_state_default = {'context_mode': 2, 'context_lines': 50, 'last_total_lines': 100}
    interface_default = CopilotInterface(MockConfig(), session_state=session_state_default)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_default.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_default.session_state.get('context_lines') == 50

    # Test 2: LINES mode at expanded 100 lines -> expands beyond 100
    session_state_expanded = {'context_mode': 2, 'context_lines': 100, 'last_total_lines': 100}
    interface_expanded = CopilotInterface(MockConfig(), session_state=session_state_expanded)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_expanded.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_expanded.session_state.get('context_lines') > 100


def test_copilot_single_mode_retains_command_block():
    from connpy.cli.terminal_ui import CopilotInterface

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    raw_bytes = b"router# cmd1\r\nrouter# cmd2\r\nrouter# cmd3\r\nrouter# "
    blocks = [
        (0, 10, "router# cmd1"),
        (10, 20, "router# cmd2"),
        (20, 30, "router# cmd3"),
        (30, 40, "router#")
    ]

    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "Ok", "commands": [], "risk_level": "low"}

    async def mock_prompt_async(self, *args, **kwargs):
        return "cancel"

    # Test 1: In SINGLE mode at default (context_cmd = 1), stays at 1
    session_state_default = {'context_mode': 1, 'context_cmd': 1, 'last_total_cmds': 2}
    interface_default = CopilotInterface(MockConfig(), session_state=session_state_default)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_default.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_default.session_state.get('context_cmd') == 1

    # Test 2: In SINGLE mode at past command (context_cmd = 2 > 1), becomes 2 + 2 = 4 to stay locked on past command
    session_state_custom = {'context_mode': 1, 'context_cmd': 2, 'last_total_cmds': 2}
    interface_custom = CopilotInterface(MockConfig(), session_state=session_state_custom)
    with patch('prompt_toolkit.PromptSession.prompt_async', mock_prompt_async):
        asyncio.run(interface_custom.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))
    assert interface_custom.session_state.get('context_cmd') == 4


def test_aask_copilot_notes_parsing(mock_acompletion):
    agent = ai(DummyConfig())
    
    async def mock_ac(*args, **kwargs):
        return MockAsyncIterator([
            MockChunk("<notes>Tool used: mcp_cisco__search. MTU mismatch suspected.</notes>"),
            MockChunk("<guide>Check MTU on eth0.</guide>"),
            MockChunk("<risk>low</risk>")
        ])
    
    mock_acompletion.side_effect = mock_ac
    
    async def run_test():
        return await agent.aask_copilot("Router#", "Why is ping failing?", node_info={"chat_history": [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi"}]})
    
    result = asyncio.run(run_test())
    
    assert result["error"] is None
    assert result["notes"] == "Tool used: mcp_cisco__search. MTU mismatch suspected."
    assert result["guide"] == "Check MTU on eth0."
    
    # Check that messages passed to acompletion included chat_history
    call_args = mock_acompletion.call_args[1]
    msgs = call_args["messages"]
    assert len(msgs) == 4 # system, user(hello), asst(hi), current_user
    assert msgs[1]["content"] == "hello"
    assert msgs[2]["content"] == "hi"
    assert msgs[3]["content"] == "Why is ping failing?"


def test_process_copilot_input_mission_command():
    from connpy.services.ai_service import AIService

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    svc = AIService(MockConfig())
    session_state = {}

    # Test /mission command
    res = svc.process_copilot_input("/mission check bgp neighbors", session_state)
    assert res["action"] == "mission_start"
    assert res["clean_prompt"] == "check bgp neighbors"
    assert session_state["mission"]["active"] is True
    assert session_state["mission"]["goal"] == "check bgp neighbors"
    assert session_state["mission"]["step"] == 1

    # Test /cancel command
    res_cancel = svc.process_copilot_input("/cancel", session_state)
    assert res_cancel["action"] == "mission_cancel"
    assert session_state["mission"]["active"] is False


def test_copilot_mission_mode_lifecycle():
    from connpy.cli.terminal_ui import CopilotInterface

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    raw_bytes = b"router# show ip bgp\r\nrouter# "
    blocks = [
        (0, 20, "router# show ip bgp"),
        (20, 30, "router#")
    ]

    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "BGP is UP", "notes": "Neighbor 10.0.0.1 established", "commands": [], "risk_level": "low"}

    session_state = {
        'persona': 'engineer',
        'trust_mode': False,
        'memories': [],
        'copilot_chat_history': [],
        'os': None,
        'prompt': None,
        'mission': {
            'active': True,
            'goal': 'verify bgp status',
            'step': 1,
            'max_steps': 10,
            'start_block_idx': 0,
            'scratchpad_notes': []
        }
    }

    interface = CopilotInterface(MockConfig(), session_state=session_state)

    asyncio.run(interface.run_session(raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks))

    # Mission completed (no commands), active flag should be set to False
    assert interface.session_state['mission']['active'] is False
    # Check that a single consolidated turn was added to copilot_chat_history
    hist = interface.session_state.get('copilot_chat_history', [])
    assert len(hist) == 2
    assert hist[0]['role'] == 'user'
    assert hist[0]['content'] == '/mission verify bgp status'
    assert hist[1]['role'] == 'assistant'
    assert 'Notes: Neighbor 10.0.0.1 established' in hist[1]['content']
    assert 'Guide: BGP is UP' in hist[1]['content']


def test_copilot_mission_pause_feedback_and_cancel():
    from connpy.cli.terminal_ui import CopilotInterface
    from unittest.mock import patch

    class MockConfig:
        def __init__(self):
            self.config = {"ai": {}}
            self.defaultdir = "/tmp"

    raw_bytes = b"router# show ip bgp\r\nrouter# "
    blocks = [
        (0, 20, "router# show ip bgp"),
        (20, 30, "router#")
    ]

    # AI returns commands to trigger rejection
    async def mock_ai_call(active_buffer, question, on_chunk, node_info):
        return {"guide": "Checking routes", "notes": "Need more info", "commands": ["clear ip bgp *"], "risk_level": "high"}

    session_state = {
        'persona': 'engineer',
        'trust_mode': False,
        'memories': [],
        'copilot_chat_history': [],
        'os': None,
        'prompt': None,
        'mission': {
            'active': True,
            'goal': 'troubleshoot routing',
            'step': 2,
            'max_steps': 10,
            'start_block_idx': 0,
            'scratchpad_notes': []
        }
    }

    interface = CopilotInterface(MockConfig(), session_state=session_state)

    # Simulate user rejecting the command ('n')
    with patch('prompt_toolkit.PromptSession.prompt_async', return_value='n'):
        action, commands, custom_cmd = asyncio.run(interface.run_session(
            raw_bytes=raw_bytes, node_info={"name": "test"}, on_ai_call=mock_ai_call, blocks=blocks
        ))

    # Mission should now be paused (active=True, paused=True)
    assert interface.session_state['mission']['active'] is True
    assert interface.session_state['mission']['paused'] is True


def test_spec37_copilot_context_blocks_6wind_ansi_backspace_and_tab_edits():
    from connpy.services.ai_service import AIService

    svc = AIService(None)
    node_info = {"prompt": "6WIND-PE1>"}

    cases = [
        b"6WIND-PE1> show statx\x1b[1D\x1b[Ke\r\n",
        b"6WIND-PE1> show statx\x1b[1D \x1b[1De\r\n",
        b"6WIND-PE1> show xxxxx\x08\x08\x08\x08\x08\x1b[Kstate\r\n",
        b"6WIND-PE1> sh\x1b[12Gshow state\r\n",
        b":\x1b[K\x07\r\x1b[K\x1b[?1l\x1b>6WIND-PE1> show state\r\n",
        b"\x1b[32m6WIND-PE1>\x1b(B\x1b[m show state\r\n",
    ]
    for raw in cases:
        raw_bytes = raw + b"eth0 UP\r\n6WIND-PE1> "
        positions = [(0, None), (len(raw), None)]
        blocks = svc.build_context_blocks(raw_bytes, positions, node_info)
        valid_blocks = [b for b in blocks if "CURRENT CONTEXT" not in b[2]]
        assert len(valid_blocks) == 1, f"expected 1 block for {raw!r}, got {blocks!r}"
        assert valid_blocks[0][2] == "6WIND-PE1> show state", (
            f"unexpected preview for {raw!r}: {valid_blocks[0][2]!r}"
        )

    # Explicit Cisco '$' horizontal-scroll regression assertion
    cisco_part1 = 'RP/0/RP0/CPU0:xrd#show interfaces * | inc "rate|up|descr$'
    cisco_part2 = 'up|descr|extra"'
    cisco_raw = (cisco_part1 + "\r" + cisco_part2 + "\r\n").encode()
    cisco_bytes = cisco_raw + b"GigE0/0/0/0 up\r\nRP/0/RP0/CPU0:xrd# "
    cisco_blocks = svc.build_context_blocks(
        cisco_bytes,
        [(0, None), (len(cisco_raw), None)],
        {"prompt": "RP/0/RP0/CPU0:xrd#"},
    )
    cisco_valid = [b for b in cisco_blocks if "CURRENT CONTEXT" not in b[2]]
    assert len(cisco_valid) == 1
    assert 'show interfaces * | inc "rate|up|descr|extra"' in cisco_valid[0][2]
