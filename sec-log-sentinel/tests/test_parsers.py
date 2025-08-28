from sec_log_sentinel.parsers import parse_line
def test_parse_line():
    s = '127.0.0.1 - - [10/Oct/2023:13:55:36 +0300] "GET /a HTTP/1.1" 200 612 "-" "UA"'
    rec = parse_line(s)
    assert rec["ip"] == "127.0.0.1"
    assert rec["method"] == "GET"
    assert rec["status"] == 200
