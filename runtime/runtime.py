"""Wraps a builder's app.py so it can run as a function. The builder only writes handle()."""
import app  # the builder's file


def lambda_handler(event, context):
    out = app.handle(event)  # an HTML string, or {"html": ..., "saved": {...}}
    return out if isinstance(out, dict) else {"html": out}
