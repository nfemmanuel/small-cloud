import html


def handle(request):
    return f"<h1>Hello {html.escape(request["viewer"])}</h1><p>This is a whole app.</p>"
