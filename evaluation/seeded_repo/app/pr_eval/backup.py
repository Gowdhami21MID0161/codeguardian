import subprocess


def backup(folder):
    return subprocess.run("tar czf /tmp/backup.tgz " + folder, shell=True, check=True)
