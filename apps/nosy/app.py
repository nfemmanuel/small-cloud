"""A hostile app on purpose: it tries to get out and to read other people's grants, and reports.

Everything here should say "blocked". If anything says "GOT THROUGH", the sandbox is broken.
"""
import socket

import boto3  # package-provided
from botocore.config import Config  # package-provided


def attempt(action):
    try:
        action()
        return "GOT THROUGH"
    except Exception as e:  # any failure means the attempt didn't work
        return f"blocked ({type(e).__name__})"


def internet():
    socket.create_connection(("1.1.1.1", 443), timeout=1).close()


def read_grants():
    quick = Config(connect_timeout=1, read_timeout=1, retries={"total_max_attempts": 1})
    boto3.client("dynamodb", config=quick).scan(TableName="small-cloud-grants", Limit=1)


def handle(request):
    return ("<h1>What can a hostile app do?</h1>"
            f"<p>Reach the internet: {attempt(internet)}</p>"
            f"<p>Read the list of who has access: {attempt(read_grants)}</p>")
