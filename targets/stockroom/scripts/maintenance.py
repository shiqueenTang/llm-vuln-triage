"""Operator maintenance tool. Run by hand on the server; not reachable over HTTP."""
import argparse
import subprocess
import sys

BACKUP_CMD = "sqlite3 /var/lib/stockroom/stockroom.db '.backup /var/backups/stockroom.db'"


def backup():
    subprocess.run(BACKUP_CMD, shell=True, check=True)


def vacuum(db_path):
    subprocess.run("sqlite3 " + db_path + " 'VACUUM;'", shell=True, check=True)


def run_query(expr):
    """Evaluate a Python expression typed by the operator, for quick fixes."""
    return eval(expr)


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["backup", "vacuum", "eval"])
    parser.add_argument("arg", nargs="?")
    args = parser.parse_args(argv)
    if args.command == "backup":
        backup()
    elif args.command == "vacuum":
        vacuum(args.arg)
    else:
        print(run_query(args.arg))


if __name__ == "__main__":
    main(sys.argv[1:])
