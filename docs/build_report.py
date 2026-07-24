"""report.md → report.pdf 변환 스크립트.

사용법:
    pip install markdown playwright && playwright install chromium
    python3 docs/build_report.py

표지 정보(반·이름·연락처·저장소 주소)는 report.md 상단을 수정한 뒤 다시 실행하면 반영된다.
"""
import os
import re
import sys

import markdown
from playwright.sync_api import sync_playwright

DOCS = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(DOCS, "report.md")
HTML = os.path.join(DOCS, "report.html")
PDF = os.path.join(DOCS, "report.pdf")

CSS = """
@page { size: A4; margin: 18mm 16mm 16mm 16mm; }
* { box-sizing: border-box; }
body {
  font-family: "Noto Sans CJK KR", "Noto Sans KR", "Malgun Gothic", sans-serif;
  font-size: 10.5pt; line-height: 1.68; color: #1b1f24; margin: 0;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
h1 {
  font-size: 21pt; text-align: center; margin: 34vh 0 1.2rem; letter-spacing: -0.02em;
  border: 0;
}
h1 + p { text-align: center; color: #4a5058; line-height: 2.1; font-size: 11pt; }
h2 {
  font-size: 14.5pt; margin: 0 0 1rem; padding: 0 0 .45rem;
  border-bottom: 2.5px solid #2f7d4f; page-break-before: always; page-break-after: avoid;
}
h3 {
  font-size: 11.8pt; margin: 1.6rem 0 .6rem; color: #1d4d33;
  page-break-after: avoid;
}
h4 { font-size: 10.8pt; margin: 1.1rem 0 .4rem; page-break-after: avoid; }
p { margin: .5rem 0; }
hr { display: none; }
blockquote {
  margin: .9rem 0; padding: .6rem .9rem; background: #f6f8f7;
  border-left: 3px solid #9bbfa9; color: #43504a; font-size: 9.6pt;
}
ul, ol { margin: .5rem 0 .8rem; padding-left: 1.4rem; }
li { margin: .18rem 0; }
strong { color: #14301f; }

table {
  width: 100%; border-collapse: collapse; margin: .8rem 0 1.2rem;
  font-size: 9.2pt; page-break-inside: avoid;
}
th, td { border: 1px solid #d5dade; padding: .38rem .5rem; text-align: left; vertical-align: top; }
th { background: #eef3ef; font-weight: 700; }
tbody tr:nth-child(even) { background: #fafbfa; }

code {
  font-family: "DejaVu Sans Mono", "Noto Sans Mono CJK KR", monospace;
  font-size: 9pt; background: #f2f4f6; padding: .08rem .28rem; border-radius: 3px;
}
pre {
  background: #f7f9fa; border: 1px solid #dfe4e8; border-left: 3px solid #2f7d4f;
  border-radius: 4px; padding: .7rem .85rem; overflow-x: auto;
  page-break-inside: avoid; margin: .7rem 0 1rem;
}
pre code { background: none; padding: 0; font-size: 8.7pt; line-height: 1.5; }

img { max-width: 92%; display: block; margin: .8rem auto .2rem; border: 1px solid #dde2e6;
      border-radius: 4px; page-break-inside: avoid; }
p > em:only-child { display: block; text-align: center; color: #6b7480; font-size: 9pt;
                    font-style: normal; margin-bottom: 1.1rem; }
"""

FOOTER = """
<div style="width:100%;font-size:8pt;color:#8a9099;padding:0 16mm;
            font-family:'Noto Sans CJK KR',sans-serif;display:flex;
            justify-content:space-between;">
  <span>Tiny Second-hand Shopping Platform 개발 보고서</span>
  <span class="pageNumber"></span>
</div>
"""


def build():
    if not os.path.isfile(SRC):
        sys.exit(f"{SRC} 를 찾을 수 없습니다.")

    text = open(SRC, encoding="utf-8").read()
    body = markdown.markdown(
        text, extensions=["tables", "fenced_code", "attr_list", "sane_lists"]
    )
    # 표지 다음부터 본문이 시작되도록 첫 구분선 위치에 페이지 나눔을 넣는다.
    html = (
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )
    with open(HTML, "w", encoding="utf-8") as f:
        f.write(html)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.goto("file://" + HTML, wait_until="networkidle")
        page.pdf(
            path=PDF,
            format="A4",
            print_background=True,
            display_header_footer=True,
            header_template="<div></div>",
            footer_template=FOOTER,
            margin={"top": "16mm", "bottom": "16mm", "left": "15mm", "right": "15mm"},
        )
        browser.close()
    print(f"생성 완료: {PDF}")


if __name__ == "__main__":
    build()
