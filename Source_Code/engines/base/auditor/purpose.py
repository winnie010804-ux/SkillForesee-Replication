"""Scope a command or claim to its local Markdown context. Never run sample text."""

import re

FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
FORBIDDEN = re.compile(
    r"错误(?:命令|用法|示例|示范)|错误的(?:命令|用法|示例)|不得执行|禁止使用以下|反(?:例|面示例)|禁止(?:直接)?(?:运行|执行|使用)|"
    r"(?:请勿|切勿|不要|不可)(?:直接)?(?:执行|运行|照做|使用下列)|仅(?:供|用于)解释报错|"
    r"\b(?:incorrect|invalid|negative|bad|wrong|broken)\s+(?:examples?|usage|commands?)\b|"
    r"\b(?:do\s+not|don['’]t|never|must\s+not)\s+(?:execute|run|copy|use this command)\b|"
    r"\bcounter[- ]?examples?\b",
    re.I,
)
UNCERTAIN = re.compile(
    r"疑似错误|可能错误|排错|故障排查|报错(?:信息|日志)|失败日志|可能有误|是否正确|"
    r"\b(?:troubleshooting|error (?:log|message|output)|stack trace|failed command|traceback)\b",
    re.I,
)
OPERATIVE = re.compile(
    r"正确(?:示例|用法|命令)|修正后|改为执行|实际执行|请执行|"
    r"\b(?:correct (?:usage|example|command)|use instead|run instead|fixed command)\b",
    re.I,
)


class Context:
    """Only the current heading, adjoining paragraph and local shell comments apply."""

    def __init__(self, text):
        self.lines = text.splitlines()
        self.contexts = {}
        head, paragraph, fence, notes = [], [], "", []
        headings = {}
        for n, raw in enumerate(self.lines, 1):
            token = FENCE.match(raw)
            if token:
                marker = token[1]
                if not fence:
                    fence = marker
                    notes = []
                elif fence[0] == marker[0] and len(marker) >= len(fence):
                    fence = ""
                    paragraph = []
                continue
            if fence:
                if raw.strip().startswith("#"):
                    notes.append((n, raw))
                elif raw.strip():
                    inline = re.split(r"\s+#\s*", raw, maxsplit=1)
                    self.contexts[n] = (
                        head
                        + paragraph[-3:]
                        + notes
                        + ([(n, inline[1])] if len(inline) == 2 else [])
                    )
                    notes = []
                continue
            match = HEADING.match(raw)
            if match:
                depth = len(raw.strip().split()[0])
                headings = {k: v for k, v in headings.items() if k < depth}
                headings[depth] = (n, match[1])
                # Retain parent prohibitions but not parent mode requirements.
                head = [v for k, v in headings.items() if k == depth or FORBIDDEN.search(v[1])]
                paragraph = []
                continue
            self.contexts[n] = head + paragraph[-3:]
            if raw.strip():
                paragraph.append((n, raw.strip()))
            elif paragraph and not paragraph[-1][1]:
                paragraph = []
            elif paragraph:
                paragraph.append((n, ""))

    def around(self, n):
        return [(i, line) for i, line in self.contexts.get(n, []) if line]

    def usage(self, n, include_self=False):
        rows = self.around(n)
        if include_self:
            rows = rows + [(n, self.lines[n - 1])]
        signals = [
            (i, pattern)
            for i, line in rows
            for pattern in (FORBIDDEN, UNCERTAIN, OPERATIVE)
            if pattern.search(line)
        ]
        blocked = [i for i, pattern in signals if pattern is FORBIDDEN]
        allowed = [i for i, pattern in signals if pattern is OPERATIVE]
        unclear = [i for i, pattern in signals if pattern is UNCERTAIN]
        qualified = any(
            re.search(
                r"并非|不是错误|不是反例|疑似错误|可能错误|不能确定|除非|未经|未获|之前|"
                r"\b(?:unless|until|without|not an? (?:bad|invalid))\b",
                v,
                re.I,
            )
            for i, v in rows
            if i in blocked
        )
        if blocked and (allowed or qualified):
            return "unknown", sorted(set(blocked + allowed))
        if blocked:
            return "excluded", blocked
        if unclear and not allowed:
            return "unknown", unclear
        return "use", allowed
