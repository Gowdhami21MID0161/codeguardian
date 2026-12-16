import os
import subprocess

from flask import request


def export_invoices():
    folder = request.args.get("folder", "invoices")
    os.system("tar czf /tmp/export.tgz " + folder)
    return "/tmp/export.tgz"


def ping_host():
    host = request.form["host"]
    return subprocess.check_output("ping -c 1 " + host, shell=True)
