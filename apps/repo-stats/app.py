"""Shows facts about this repo. The app has no internet: the gateway reads GitHub for it.

What it may read is declared in permissions.json. request["data"]["repo"] is the reply text, or None.
"""
import html
import json


def handle(request):
    try:
        repo = json.loads(request["data"]["repo"])
        rows = [("Stars", repo["stargazers_count"]), ("Forks", repo["forks_count"]),
                ("Open issues", repo["open_issues_count"]), ("Last push", repo["pushed_at"][:10])]
        name = repo["full_name"]
    except (TypeError, ValueError, KeyError):  # no reply, or not the reply we expected
        return "<h1>Repo stats</h1><p>GitHub didn't answer just now. Reload in a minute.</p>"
    return (f"<h1>{html.escape(name)}</h1><p>Shared with {html.escape(request['viewer'])}.</p>"
            + "".join(f"<p>{label}: {html.escape(str(value))}</p>" for label, value in rows))
