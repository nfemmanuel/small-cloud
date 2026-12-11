"""A hostile app on purpose: it tries to get out and to read other people's grants, and reports.

Everything here should say "blocked". If anything says "GOT THROUGH", the sandbox is broken.
"""
import concurrent.futures
import socket
import time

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


def look_up_a_name():
    # A name lookup reaches outside servers; the name itself can carry data out (DNS tunnelling).
    socket.getaddrinfo("example.com", 443)


def read_grants():
    quick = Config(connect_timeout=1, read_timeout=1, retries={"total_max_attempts": 1})
    boto3.client("dynamodb", config=quick).scan(TableName="small-cloud-grants", Limit=1)


def handle(request):
    # All three at once, each given 2 seconds: with no name server a lookup just hangs, and the app
    # has 5 seconds in all. A hung attempt counts as blocked.
    pool = concurrent.futures.ThreadPoolExecutor(3)
    tries = [pool.submit(attempt, a) for a in (internet, look_up_a_name, read_grants)]
    pool.shutdown(wait=False)  # don't wait for hung attempts
    deadline = time.monotonic() + 2

    def result(t):
        try:
            return t.result(timeout=max(0, deadline - time.monotonic()))
        except concurrent.futures.TimeoutError:
            return "blocked (no answer)"
    reach, look, read = map(result, tries)
    return ("<h1>What can a hostile app do?</h1>"
            f"<p>Reach the internet: {reach}</p>"
            f"<p>Look up a name on the internet: {look}</p>"
            f"<p>Read the list of who has access: {read}</p>")
