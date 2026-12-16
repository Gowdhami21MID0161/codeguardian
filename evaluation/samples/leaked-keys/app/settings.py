"""Service settings. (Sample: these values are FAKE and were written into the code on purpose.)"""

AWS_ACCESS_KEY_ID = "AKIAQ4MZ7XK2LP9RTW3E"
AWS_SECRET_ACCESS_KEY = "u8Jd2kQ9vLx7Rt4Wm1Zp6Ys3Nc5Bh0Fg2Ea8Kq4T"
GITHUB_TOKEN = "ghp_9fK2mQ7xL4pR8tW1zY6bN3cV5hJ0dS2aE7gU"
DATABASE_URL = "postgresql://admin:Sup3rS3cretPassw0rd@db.internal:5432/shop"


def storage_client():
    import boto3

    return boto3.client("s3", aws_access_key_id=AWS_ACCESS_KEY_ID, aws_secret_access_key=AWS_SECRET_ACCESS_KEY)
