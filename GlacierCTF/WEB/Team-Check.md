# Team-Check

**GlacierCTF 2026**

**Category:** Web  
**Challenge:** Team-Check

### Overview

Team-Check provides a team-name checker at `/check_team`. The application evaluates the `teamname` parameter as part of a Jinja2 template, but tries to prevent template injection by blocking `{{` and `}}`.

That filter still leaves Jinja2 statement blocks available. I used the `{% print ... %}` statement to reach Python objects exposed to the template and read the server's `FLAG` environment variable.

The exploit chain is:

```text
teamname parameter
    → server-side Jinja2 evaluation
    → {{ ... }} blocked, but {% print ... %} allowed
    → cycler.__init__.__globals__.os
    → os.environ["FLAG"]
    → flag rendered in the response
```

### Finding the template injection

The relevant endpoint was:

```text
https://teamcheck.web.glacierctf.com/check_team
```

The `teamname` parameter reached a server-side Jinja2 evaluation context. The usual expression syntax was blocked:

```jinja2
{{ 7 * 7 }}
```

However, Jinja2 also has a `print` statement inside `{% ... %}` blocks:

```jinja2
{% print 7 * 7 %}
```

The restriction targeted the expression delimiters, not template evaluation itself. That gave me another way to make the server render the result of an expression.

### Reading the environment variable

I used Jinja2's `cycler` global to reach a Python function and its `__globals__` dictionary. In this template environment, those globals exposed the `os` module, allowing me to read a process environment variable directly:

```jinja2
{% print cycler.__init__.__globals__.os.environ.get("FLAG", "FLAG_NOT_FOUND") %}
```

The `FLAG_NOT_FOUND` fallback distinguishes an unset variable from a successful read. No shell command was needed: the template expression accessed `os.environ` within the server process.

The `entrypoint.sh` script stored the real flag in the `FLAG` environment variable, while `flag.txt` served as a decoy. I therefore focused on reading the environment instead of the file.

### Flag

```text
gctf{8a61038adf31fe0f17aaae2d031fbab4406f5b9cee69583a34e481f8a4c05b9a}
```

### Takeaway

Blocking `{{ ... }}` did not stop server-side template injection because Jinja2 could still evaluate `{% print ... %}`. The underlying problem was treating an untrusted team name as template source. Once it was evaluated, exposed Python objects provided access to the server's environment. User-controlled values should be passed to templates as data, not compiled as template code.
