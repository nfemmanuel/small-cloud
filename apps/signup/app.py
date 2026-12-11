"""Who's coming Friday? Each person with a link adds or removes their own name.

handle(request) also gets request["saved"], whatever this app saved last time ({} at first).
Returning {"html": ..., "saved": {...}} after a button press saves the new version.
"""
import html


def handle(request):
    me = request["viewer"]  # who the link was made for, so nobody can sign up as someone else
    names = request["saved"].get("names", [])
    action = request["form"].get("do", [""])[0]
    if action == "add" and me not in names:
        names = names + [me]
    elif action == "remove":
        names = [n for n in names if n != me]
    people = "".join(f"<li>{html.escape(n)}</li>" for n in names)
    button = ("<button name=do value=remove>Take my name off</button>" if me in names
              else "<button name=do value=add>I'm coming</button>")
    page = (f"<h1>Who's coming Friday?</h1><p>You are {html.escape(me)}.</p>"
            + (f"<ul>{people}</ul>" if names else "<p>Nobody yet.</p>")
            + f"<form method=post>{button}</form>")
    return {"html": page, "saved": {"names": names}}
