#!/usr/bin/env python3
"""Writes the seed inputs of the fuzz targets to seeds/<target>/, from the test vectors of the
crate's tests (tests/ipp.rs, tests/calibre.rs, tests/http.rs, the unit tests of localsend::json
and sntp). `just fuzz` runs it; the targets read seeds/<target> after corpus/<target>, so new
inputs land in corpus/ and the seeds stay as written. Each target takes a first byte of its
own (a read size, a cap or a mode): the seeds carry one."""

import os
import struct
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seeds")


def write(target, name, data):
    folder = os.path.join(ROOT, target)
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name), "wb") as out:
        out.write(data)


def ipp_string(text):
    data = text.encode() if isinstance(text, str) else text
    return struct.pack(">H", len(data)) + data


def ipp_attribute(tag, name, value):
    return bytes([tag]) + ipp_string(name) + ipp_string(value)


def ipp_request(op, request_id, document_format=None, extra=b"", doc=b""):
    out = bytes([1, 1]) + struct.pack(">HI", op, request_id) + b"\x01"
    out += ipp_attribute(0x47, "attributes-charset", "utf-8")
    out += ipp_attribute(0x48, "attributes-natural-language", "en")
    out += ipp_attribute(0x45, "printer-uri", "ipp://192.168.4.1:631/ipp/print")
    if document_format:
        out += ipp_attribute(0x49, "document-format", document_format)
    out += extra + b"\x03" + doc
    return out


def urf_page(width, height, rows):
    doc = b"UNIRAST\0" + struct.pack(">I", 1)
    header = bytearray(32)
    header[0], header[1] = 8, 0
    header[12:16] = struct.pack(">I", width)
    header[16:20] = struct.pack(">I", height)
    header[20:24] = struct.pack(">I", 300)
    return doc + bytes(header) + rows


def pwg_page(width, height, rows):
    header = bytearray(1796)
    for offset, value in [
        (276, 300),
        (280, 300),
        (372, width),
        (376, height),
        (384, 8),
        (388, 8),
        (392, width),
        (400, 18),
        (420, 1),
    ]:
        header[offset : offset + 4] = struct.pack(">I", value)
    return b"RaS2" + bytes(header) + rows


# A 2x2 black page through repeat runs; a 4x3 page of literals, a fill and a line repeat.
BLACK = urf_page(2, 2, b"\x00\x01\x00" * 2)
MIXED = urf_page(4, 3, b"\x00\xfd\x00\x40\x80\xff" + b"\x01\x01\x10\x81\x20\x30")
PWG = pwg_page(2, 1, b"\x00\x01\x28")


def http_post(body, chunked=False, expect=False):
    head = "POST /ipp/print HTTP/1.1\r\nHost: 192.168.4.1:631\r\nContent-Type: application/ipp\r\n"
    if expect:
        head += "Expect: 100-continue\r\n"
    if chunked:
        half = len(body) // 2
        framed = b"".join(
            b"%x\r\n%s\r\n" % (len(part), part)
            for part in [body[:half], body[half:]]
            if part
        )
        return (
            (head + "Transfer-Encoding: chunked\r\n\r\n").encode()
            + framed
            + b"0\r\n\r\n"
        )
    return (head + "Content-Length: %d\r\n\r\n" % len(body)).encode() + body


def net():
    print_job = ipp_request(
        0x0002, 1, "image/urf", ipp_attribute(0x42, "job-name", "page"), BLACK
    )
    jobs = [
        print_job,
        ipp_request(
            0x0002,
            2,
            "image/pwg-raster",
            b"\x02" + ipp_attribute(0x21, "copies", b"\0\0\0\1"),
            PWG,
        ),
        ipp_request(0x0004, 3, "image/urf"),
        ipp_request(
            0x000B, 4, extra=ipp_attribute(0x44, "requested-attributes", "all")
        ),
        ipp_request(0x000A, 5, extra=ipp_attribute(0x44, "which-jobs", "completed")),
        ipp_request(0x0009, 6, extra=ipp_attribute(0x21, "job-id", b"\0\0\0\1")),
        ipp_request(
            0x0008,
            7,
            extra=ipp_attribute(
                0x45, "job-uri", "ipp://192.168.4.1:631/ipp/print/job-1"
            ),
        ),
    ]
    for index, job in enumerate(jobs):
        write("ipp", "job-%d" % index, b"\x40" + http_post(job))
        write("ipp_attributes", "request-%d" % index, b"\x10" + job)
    write("ipp", "chunked", b"\x07" + http_post(print_job, chunked=True, expect=True))
    write("ipp", "keep-alive", b"\xff" + http_post(jobs[3]) + http_post(jobs[2]))
    write("ipp", "get", b"\x40GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    write("ipp_attributes", "written", b"\x21" + bytes(range(64)))
    for name, doc in [("black", BLACK), ("mixed", MIXED), ("pwg", PWG)]:
        write("raster", name, b"\x08" + doc)
    write("raster", "encoded", b"\x0b\x05\x03" + bytes(range(0, 255, 17)) * 2)

    write(
        "localsend_json",
        "prepare",
        b"\x08" + b'{"info":{"alias":"Phone","x":[1,2.5e3,{"y":null}]},'
        b'"files":{"k1":{"id":"a","fileName":"b\\u00e9k.txt","size":5,"preview":"..."},'
        b'"k2":{"fileName":"\\ud83d\\ude00.md","size":-3},"k3":"not an object","k4":{"id":7,"size":1.5}}}',
    )
    write("localsend_json", "empty", b"\x02" + b'{"files":{}}')
    write(
        "localsend_query",
        "upload",
        b"\x40POST/api/localsend/v2/upload?sessionId=s1&fileId=f%201&token=t+2",
    )
    write(
        "localsend_query", "cancel", b"\x10POST/api/localsend/v2/cancel?sessionId=abc"
    )

    def frame(text):
        data = text.encode()
        return str(len(data)).encode() + data

    init = '[9, {"passwordChallenge": "abc", "serverProtocolVersion": 1, "validExtensions": ["epub"]}]'
    book = (
        '[8, {"lpath": "Author/Book.epub", "length": 6, "calibre_id": 3, '
        '"metadata": {"title": "B\\u00e9k", "authors": ["A"], "uuid": "u"}}]'
    )
    script = (
        frame(init)
        + frame("[3, {}]")
        + frame('[19, {"libraryName": "L", "libraryUuid": "U"}]')
        + frame("[6, {}]")
        + frame("[5, {}]")
        + frame(book)
        + b"abcdef"
        + frame('[13, {"lpaths": ["Author/Book.epub", "x\\"y.txt"]}]')
        + frame('[17, {"messageKind": 1, "message": "hi"}]')
        + frame("[12, {}]")
    )
    write("calibre", "session", b"\x40" + script)
    write(
        "calibre", "password", b"\x03" + frame(init) + frame('[17, {"messageKind": 1}]')
    )
    write("calibre_json", "book", b"\x80" + book.encode())
    write(
        "calibre_json",
        "reply",
        b"\x40calibre wireless device client (on host);9090,9091",
    )

    nonce = bytes(range(1, 9))
    answer = bytearray(48)
    answer[0], answer[1] = 0x24, 2
    answer[24:32] = nonce
    answer[40:48] = struct.pack(">II", 3_950_000_000, 0x8000_0000)
    write("sntp", "answer", nonce + bytes(answer))
    write(
        "names",
        "book",
        "Bücher.epub".encode() + b"\xff" + "/books/Neue Bücher/".encode(),
    )

    write(
        "http",
        "get",
        b"GET /api/frame?after=3&wait=100 HTTP/1.1\r\nHost: dev\r\nX-Paperust-Code: AB\r\n\r\n",
    )
    form = (
        b'--b\r\nContent-Disposition: form-data; name="frame"; filename="f.bin"\r\n\r\n'
        b"\x00\x01\xff\r\n--b--\r\n"
    )
    write(
        "http",
        "upload",
        b"POST /api/display?format=raw HTTP/1.1\r\nContent-Type: multipart/form-data; "
        b"boundary=b\r\nContent-Length: %d\r\n\r\n" % len(form) + form,
    )
    write(
        "head",
        "get",
        b"\x07GET /a?b=c HTTP/1.1\r\nHost: dev\r\nContent-Length: 3\r\n\r\n",
    )
    write(
        "chunked", "body", b"\x03" + b"4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nT: v\r\n\r\n"
    )
    query = (
        struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        + b"\x08paperust\x05local\x00"
        + struct.pack(">HH", 1, 1)
    )
    write("mdns", "query", query)

    feed = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>A &amp; b</title>'
        '<link rel="next" href="?page=2"/><link rel="search" href="/s?q={searchTerms}"/>'
        '<entry><title>New</title><link type="application/atom+xml" href="../new/"/></entry>'
        "<entry><title><![CDATA[Book]]></title><author><name>Author</name></author>"
        '<link rel="http://opds-spec.org/acquisition" type="application/epub+zip" '
        'title="EPUB" length="12" href="//other/b.epub"/></entry></feed>'
    )
    write("opds", "feed", b"\x02" + feed.encode())
    write(
        "opds",
        "search",
        b"\x01<O><Url type='application/atom+xml' template='/s?q={searchTerms}&amp;p={startPage?}'/></O>",
    )
    write("opds", "link", b"\x01../a/./b?c=%20#d")


if __name__ == "__main__":
    net()
    sys.exit(0)
