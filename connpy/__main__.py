#!/usr/bin/env python3
import sys

from connpy import configfile, connapp, printer
from connpy.secret_store import parse_cli_bootstrap_args
from connpy.services.exceptions import ConnpyError


def main():
    try:
        cfg_path, recovery = parse_cli_bootstrap_args(sys.argv)
        conf = configfile(conf=cfg_path, recovery_mode=recovery)
        app = connapp(conf, recovery_mode=recovery)
        app.start()
    except ConnpyError as exc:
        printer.error(str(exc))
        sys.exit(1)


if __name__ == '__main__':
    sys.exit(main())
