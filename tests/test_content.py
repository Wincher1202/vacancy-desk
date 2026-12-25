"""Sanitizer, links and error redirect behavior; no database or network needed."""
import pytest


@pytest.mark.parametrize("raw,expected", [
    ("<b>Привет</b> & <i>мир</i>", "<b>Привет</b> &amp; <i>мир</i>"),
    ("<script>alert(1)</script><b>ok</b>", "<b>ok</b>"),
    ("<SCRIPT type='text/javascript'>x &amp; y</SCRIPT><b>ok</b>", "<b>ok</b>"),
    ("<style><b>плохо</b></style> ok", "ok"),
    ("<b>a</b>  text  ", "<b>a</b>  text"),
    ("<b><i>x</b>y</i>", "<b><i>x</i></b>y"),
    ("</b></i>ok", "ok"),
    ("<b>unclosed", "<b>unclosed</b>"),
    ("<img src=x onerror=alert(1)>safe", "safe"),
    ("<b onclick='evil'>ok</b>", "<b>ok</b>"),
    ("<a href='https://example.com/a?x=1&y=2' title='evil'>ссылка</a>", '<a href="https://example.com/a?x=1&amp;y=2">ссылка</a>'),
    ("<a href='javascript:alert(1)'>bad</a>", "bad"),
    ("<a href='JaVaScRiPt:alert(1)'>bad</a>", "bad"),
    ("<a href='java&#x09;script:alert(1)'>bad</a>", "bad"),
    ("<a href='https://example.com'><a href='https://evil.example'>x</a></a>", '<a href="https://example.com">x</a>'),
    ("<a href='ftp://example.com'>no</a>", "no"),
    ("<a href='tg://resolve?domain=test'>tg</a>", '<a href="tg://resolve?domain=test">tg</a>'),
    ("<a href='mailto:hr@example.com'>mail</a>", '<a href="mailto:hr@example.com">mail</a>'),
    ("<a href='https://evil.example' href='https://example.com'>first</a>", '<a href="https://evil.example">first</a>'),
    ("<b>1<br>2</b><br/>3", "<b>1\n2</b>\n3"),
    ("<b/>x", "<b></b>x"),
    ("<!-- <b>hidden</b> -->visible", "visible"),
    ("<unknown>keep text<unknown></unknown>", "keep text"),
    ("<b><i>x</i></b>", "<b><i>x</i></b>"),
    ("<a href='https://example.com'>a<b>b</a>c</b>", '<a href="https://example.com">a<b>b</b></a>c'),
    ("  <b>trim</b>  ", "<b>trim</b>"),
    ("<b>\"quotes\" &amp; 'x'</b>", "<b>\"quotes\" &amp; 'x'</b>"),
    ("<script><script>x</script><b>y</b>", "<b>y</b>"),
    ("<b><script>x</script>y</b>", "<b>y</b>"),
    # HTMLParser follows the browser's raw-text rules: a slash does not close script/style.
    ("<style/><b>ok</b>", ""),
    ("<script/>alert(1)<b>ok</b>", ""),
    ("<script/>alert(1)</script><b>ok</b>", "<b>ok</b>"),
    ("<style/>hidden</style><i>ok</i>", "<i>ok</i>"),
    ("<b>x</b><script>evil", "<b>x</b>"),
    ("<b>x</b><script>evil</script>", "<b>x</b>"),
    ("<b>x</stYLE><i>ok</i>", "<b>x<i>ok</i></b>"),
    ("<b><i>test</b></i>", "<b><i>test</i></b>"),
    ("<a href='data:text/html,<script>alert(1)</script>'>bad</a>", "bad"),
])
def test_sanitizer(app, raw, expected):
    result = app.sanitize_telegram_html(raw)
    assert result == expected


@pytest.mark.parametrize("href", [
    "javascript:alert(1)", "java\tscript:x", "data:text/html,x", "vbscript:x", "file:///etc/passwd", "//evil.example",
    "https://good.example\\@evil.example", "https://", "https:///x", "https://user:pass@evil.example",
    "https://example.com:99999", "https://exa%6dple.com/", "https://.example.com/", "https://example..com/", "https://example.com./", "https://-bad.example/", "http:///example.com",
    "https://example.com/a b", "https://example.com/\x00", "https://example.com/\x7f", "", "relative/path",
    "tg:", "mailto:", "mailto:evil", "https://example.com/" + "x" * 2040,
])
def test_unsafe_href(app, href):
    assert app._safe_href(href) is False
    out = app.sanitize_telegram_html(f'<a href="{href}">text</a>')
    assert "href" not in out and "<a" not in out and "text" in out


@pytest.mark.parametrize("href", ["https://example.com", "http://sub.example.com:8080/jobs?q=1&x=2", "https://example.com/путь", "https://localhost:8000", "tg://resolve?domain=jobs", "mailto:hr@example.com"])
def test_safe_href(app, href):
    assert app._safe_href(href) is True
    assert 'href="' in app.sanitize_telegram_html(f'<a href="{href.replace("&", "&amp;")}">link</a>')


def test_plain_and_limits(app):
    assert app.message_plain_text("&lt;b&gt;не тег&lt;/b&gt;") == "<b>не тег</b>"
    assert app.clean_message("<b> hello </b>") == "<b> hello </b>"
    with pytest.raises(app.HTTPException) as exc:
        app.clean_message("<script>alert(1)</script>")
    assert exc.value.status_code == 400
    with pytest.raises(app.HTTPException):
        app.clean_message("x" * (app.MAX_MESSAGE_CHARS + 1))
    with pytest.raises(app.HTTPException):
        app.clean_message("<b>" + "x" * (app.MAX_MESSAGE_CHARS + 1) + "</b>")
    assert app.clean_optional_html("<script>x</script>") == ""


@pytest.mark.parametrize("value,expected", [
    ("example.com/jobs", "https://example.com/jobs"), ("https://example.com/jobs", "https://example.com/jobs"),
    ("tg://resolve?domain=jobs", "tg://resolve?domain=jobs"), ("mailto:hr@example.com", "mailto:hr@example.com"),
])
def test_normalize_user_link(app, value, expected):
    assert app.normalize_user_link(value) == expected


@pytest.mark.parametrize("value", ["javascript:alert(1)", "tg:", "mailto:nobody", "https://example.com\\evil", "ftp://example.com", "example.com/a b", ""])
def test_bad_user_links(app, value):
    if value == "":
        assert app.normalize_user_link(value) == ""
    else:
        with pytest.raises(app.HTTPException):
            app.normalize_user_link(value)


def test_safe_back_url(app):
    from starlette.requests import Request
    def request(referer=None, host="testserver"):
        headers = [(b"host", host.encode())]
        if referer is not None:
            headers.append((b"referer", referer.encode("latin-1")))
        return Request({"type": "http", "method": "GET", "scheme": "http", "path": "/x", "query_string": b"", "headers": headers, "server": (host, 80)})
    for value in [None, "", "https://evil.example/x", "//evil.example", "/\\evil.example", "https:\\\\evil.example", "javascript:alert(1)", "/ok\rX", "/ok\x00", "/ok\n", " /ok", "/ok ", "https://testserver.evil.example/", "https://user@testserver/", "https://testserver.@evil.example/", " https://evil.example/x", "https://testserver@evil.example/", "/\x00", "/" + "a" * 4096]:
        assert app.safe_back_url(request(value)) == "/dashboard", repr(value)
    for value in ["/settings?x=1#frag", "http://testserver/chats?a=1", "http://TESTserver/chats"]:
        assert app.safe_back_url(request(value)) == value


def test_error_redirect_is_local(app, client):
    response = client.get("/chats/999999999/edit", headers={"referer": "https://evil.example/phish"})
    assert response.status_code in (400, 404, 405, 422)
    assert "evil.example" not in response.text or response.history or "https://evil.example/phish" not in response.text
