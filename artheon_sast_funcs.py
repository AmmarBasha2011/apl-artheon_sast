"""مولّد تلقائياً — مكتبة artheon_sast لـ APL.

مكتبة language_analyzer للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية language_analyzer، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

ARTHEON_SAST_FUNCS = {
    "لانجواج_اناليزير_سيكوريتي_سكانير_سيكوريتي_سكانير": "language_analyzer.security_scanner.SecurityScanner",
    "لانجواج_اناليزير_سيكوريتي_سكانير_سيكوريتي_سكانير_جد_ساورك_فيليس": "language_analyzer.security_scanner.SecurityScanner.find_source_files",
    "لانجواج_اناليزير_سيكوريتي_سكانير_سيكوريتي_سكانير_جينيرات_هتمل_ريبورت": "language_analyzer.security_scanner.SecurityScanner.generate_html_report",
    "لانجواج_اناليزير_سيكوريتي_سكانير_سيكوريتي_سكانير_سكان": "language_analyzer.security_scanner.SecurityScanner.scan",
    "لانجواج_اناليزير_هتمل_ريبورتير_HTML_ريبورتير": "language_analyzer.html_reporter.HTMLReporter",
    "لانجواج_اناليزير_هتمل_ريبورتير_HTML_ريبورتير_جينيرات": "language_analyzer.html_reporter.HTMLReporter.generate",
}

ARTHEON_SAST_CONSTS = {
}

IMPORT_MODULES = ['language_analyzer', 'language_analyzer.html_reporter', 'language_analyzer.security_scanner']
IMPORT_CHECK = r"(?<![\w.])(?:language_analyzer)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

ARTHEON_SAST_HELP = [
    "# artheon_sast - مكتبة language_analyzer للغة APL",
]

_ARTHEON_SAST_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _artheon_sast_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in ARTHEON_SAST_CONSTS:
        return ARTHEON_SAST_CONSTS[word]
    if word in ARTHEON_SAST_FUNCS:
        return ARTHEON_SAST_FUNCS[word] + (open_paren or "")
    return match.group(0)


def ARTHEON_SAST_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _ARTHEON_SAST_TOKEN.sub(_artheon_sast_replace, text)
