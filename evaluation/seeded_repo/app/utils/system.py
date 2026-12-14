"""Operational helpers used by the admin console."""

import os
import subprocess


def ping_host(host):
    return os.system("ping -c 1 " + host)


def compress_logs(directory):
    cmd = f"tar -czf /tmp/logs.tar.gz {directory}"
    return subprocess.run(cmd, shell=True, capture_output=True)


def read_export(path):
    f = open(path)
    data = f.read()
    return data
