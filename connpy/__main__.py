#!/usr/bin/env python3
import sys

from connpy import configfile, connapp, printer
from connpy.cli.shell_fastpath import is_shell_fastpath_argv, run_shell_fastpath
from connpy.secret_store import parse_cli_bootstrap_args_ex
from connpy.services.exceptions import ConnpyError


def main():
    try:
        argv = sys.argv[1:]
        cfg_path, recovery, read_only = parse_cli_bootstrap_args_ex(sys.argv)
        if read_only:
            from connpy.cli.status_handler import (
                is_status_fastpath_argv,
                run_status_fastpath,
            )

            if is_status_fastpath_argv(argv):
                return run_status_fastpath(cfg_path, argv)
        conf = configfile(conf=cfg_path, recovery_mode=recovery, read_only=read_only)
        if is_shell_fastpath_argv(argv, recovery_mode=recovery):
            return run_shell_fastpath(conf, argv)
        app = connapp(conf, recovery_mode=recovery)
        app.start()
    except ConnpyError as exc:
        printer.error(str(exc))
        sys.exit(1)


if __name__ == '__main__':
    sys.exit(main())
