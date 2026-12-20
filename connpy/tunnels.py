import asyncio
import fcntl
import os
import signal
import struct
import sys
import termios
import threading
import tty
from contextlib import suppress


class LocalStream:
    """
    Asynchronous stream wrapper for local stdin/stdout.
    Handles terminal raw mode, async I/O, and SIGWINCH signals.
    """
    def __init__(self, *, winch_debounce_seconds: float = 0.0, output_writer=None):
        self.stdin_fd = sys.stdin.fileno()
        self.stdout_fd = sys.stdout.fileno()
        self.original_tty_settings = None
        self.resize_callback = None
        self.winch_debounce_seconds = max(0.0, float(winch_debounce_seconds or 0.0))
        self.output_writer = output_writer
        self._winch_timer_handle = None
        self._reader_queue = asyncio.Queue()
        self._loop = None

    def setup(self, resize_callback=None):
        self._loop = asyncio.get_running_loop()
        self.resize_callback = resize_callback
        
        # Save original terminal settings
        try:
            self.original_tty_settings = termios.tcgetattr(self.stdin_fd)
            tty.setraw(self.stdin_fd)
        except termios.error:
            # Not a TTY, maybe piped or redirected
            pass

        # Set stdin non-blocking
        flags = fcntl.fcntl(self.stdin_fd, fcntl.F_GETFL)
        fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

        # Setup read callback
        self._loop.add_reader(self.stdin_fd, self._read_ready)

        # Register SIGWINCH
        if resize_callback:
            try:
                self._loop.add_signal_handler(signal.SIGWINCH, self._handle_winch)
            except (NotImplementedError, RuntimeError):
                # signal handling not supported on some loops (e.g., Windows Proactor)
                pass

    def stop_reading(self):
        """Temporarily stop reading from stdin."""
        if self._loop and self.stdin_fd is not None:
            try:
                self._loop.remove_reader(self.stdin_fd)
            except Exception:
                pass

    def start_reading(self):
        """Resume reading from stdin."""
        if self._loop and self.stdin_fd is not None:
            try:
                # Ensure we don't add it twice
                self._loop.remove_reader(self.stdin_fd)
            except Exception:
                pass
            self._loop.add_reader(self.stdin_fd, self._read_ready)

    def teardown(self):
        if self._winch_timer_handle is not None:
            with suppress(RuntimeError, AttributeError):
                self._winch_timer_handle.cancel()
            self._winch_timer_handle = None
        if self._loop:
            try:
                self._loop.remove_reader(self.stdin_fd)
            except Exception:
                pass
            if self.resize_callback:
                try:
                    self._loop.remove_signal_handler(signal.SIGWINCH)
                except Exception:
                    pass

        # Restore terminal settings
        if self.original_tty_settings is not None:
            try:
                termios.tcsetattr(self.stdin_fd, termios.TCSADRAIN, self.original_tty_settings)
            except termios.error:
                pass
                
        # Restore blocking mode for stdin
        try:
            flags = fcntl.fcntl(self.stdin_fd, fcntl.F_GETFL)
            fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
        except Exception:
            pass

    def _read_ready(self):
        try:
            # Read whatever is available
            data = os.read(self.stdin_fd, 4096)
            if data:
                self._reader_queue.put_nowait(data)
            else:
                self._reader_queue.put_nowait(b'') # EOF
        except BlockingIOError:
            pass
        except OSError:
             self._reader_queue.put_nowait(b'') # EOF on error

    async def read(self) -> bytes:
        """Asynchronously read bytes from stdin."""
        return await self._reader_queue.get()

    async def write(self, data: bytes):
        """Asynchronously write bytes to stdout."""
        if not data:
            return
        
        try:
            if self.output_writer is not None:
                self.output_writer(data)
            else:
                os.write(self.stdout_fd, data)
        except OSError:
            pass

    def _emit_winch_resize(self):
        self._winch_timer_handle = None
        if self.resize_callback:
            try:
                # Use ioctl to get the current window size
                s = struct.pack("HHHH", 0, 0, 0, 0)
                a = fcntl.ioctl(self.stdout_fd, termios.TIOCGWINSZ, s)
                rows, cols, _, _ = struct.unpack("HHHH", a)
                if rows > 0 and cols > 0:
                    self.resize_callback(rows, cols)
            except Exception:
                pass

    def reinstall_sigwinch_and_catchup(self):
        """Reinstall SIGWINCH on the active loop and emit an immediate TIOCGWINSZ catch-up."""
        if not self.resize_callback:
            return
        if self._winch_timer_handle is not None:
            with suppress(RuntimeError, AttributeError):
                self._winch_timer_handle.cancel()
            self._winch_timer_handle = None
        if (
            self._loop is not None
            and not self._loop.is_closed()
            and threading.current_thread() is threading.main_thread()
        ):
            with suppress(NotImplementedError, RuntimeError, ValueError, OSError):
                self._loop.remove_signal_handler(signal.SIGWINCH)
            with suppress(NotImplementedError, RuntimeError, ValueError, OSError):
                self._loop.add_signal_handler(signal.SIGWINCH, self._handle_winch)
        self._emit_winch_resize()

    def _handle_winch(self):
        if self.resize_callback and self._loop is not None:
            if self.winch_debounce_seconds > 0.0:
                if self._winch_timer_handle is not None:
                    with suppress(RuntimeError, AttributeError):
                        self._winch_timer_handle.cancel()
                self._winch_timer_handle = self._loop.call_later(
                    self.winch_debounce_seconds,
                    self._emit_winch_resize,
                )
            else:
                self._loop.call_soon(self._emit_winch_resize)


class RemoteStream:
    """
    Asynchronous stream wrapper for gRPC remote connections.
    Bridges the blocking gRPC iterators with the async _async_interact_loop.
    """
    def __init__(self, request_iterator, response_queue):
        self.request_iterator = request_iterator
        self.response_queue = response_queue
        self.running = True
        self._reader_queue = asyncio.Queue()
        self.copilot_queue = asyncio.Queue()
        self.resize_callback = None
        self._loop = None
        self.t = None

    def setup(self, resize_callback=None):
        self._loop = asyncio.get_running_loop()
        self.resize_callback = resize_callback
        
        def read_requests():
            try:
                for req in self.request_iterator:
                    if not self.running:
                        break
                    if req.cols > 0 and req.rows > 0:
                        if self.resize_callback:
                            self._loop.call_soon_threadsafe(self.resize_callback, req.rows, req.cols)
                    # Copilot dispatching
                    copilot_msg = {}
                    if getattr(req, "copilot_question", ""):
                        copilot_msg.update({
                            "question": req.copilot_question,
                            "context_buffer": getattr(req, "copilot_context_buffer", ""),
                            "node_info_json": getattr(req, "copilot_node_info_json", "")
                        })
                    if getattr(req, "copilot_action", ""):
                        copilot_msg["action"] = req.copilot_action
                        if getattr(req, "copilot_node_info_json", ""):
                            copilot_msg["node_info_json"] = req.copilot_node_info_json
                    
                    if copilot_msg:
                        self._loop.call_soon_threadsafe(self.copilot_queue.put_nowait, copilot_msg)
                    if req.stdin_data:
                        self._loop.call_soon_threadsafe(self._reader_queue.put_nowait, req.stdin_data)
            except Exception:
                pass
            finally:
                if self._loop and not self._loop.is_closed():
                    try:
                        self._loop.call_soon_threadsafe(self._reader_queue.put_nowait, b'')
                    except RuntimeError:
                        pass
                
        self.t = threading.Thread(target=read_requests, daemon=True)
        self.t.start()

    def teardown(self):
        self.running = False
        self.response_queue.put(None) # Signal EOF

    async def read(self) -> bytes:
        """Asynchronously read bytes from the gRPC iterator queue."""
        return await self._reader_queue.get()

    async def write(self, data: bytes):
        """Asynchronously write bytes to the gRPC response queue."""
        if data:
            self.response_queue.put(data)
