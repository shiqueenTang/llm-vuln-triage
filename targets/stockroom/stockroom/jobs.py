"""Shell jobs started from the web app."""
import os
import shlex
import subprocess


def ping_host(host):
    """Check that a supplier host answers."""
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out.decode()


def disk_usage():
    """Disk usage of the data volume, shown on the status page."""
    out = subprocess.run("df -h /var/lib/stockroom", shell=True, capture_output=True, text=True)
    return out.stdout


def archive_report(name):
    """Compress a report. The name comes from the request."""
    os.system("gzip -k /var/lib/stockroom/reports/%s" % name)


def count_lines(path):
    """Line count of a server-side file. path is built by the app."""
    out = subprocess.run(["wc", "-l", path], capture_output=True, text=True)
    return out.stdout


def lookup_dns(domain):
    """DNS lookup for the supplier page, quoted with shlex."""
    cmd = "host " + shlex.quote(domain)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
