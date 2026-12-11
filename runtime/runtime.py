"""Wraps a builder's app.py so it can run as a function. The builder only writes handle()."""
import app  # the builder's file


def lambda_handler(event, context):
    return {"html": app.handle(event)}
