from __future__ import annotations

from typing import Any

from jinja2 import Environment, PackageLoader

from quantumscan.models import Finding


def to_html(findings: list[Finding], counts: dict[str, int], steps: list[dict[str, Any]]) -> str:
    env = Environment(loader=PackageLoader("quantumscan.report", "templates"), autoescape=True,
                      trim_blocks=True, lstrip_blocks=True)
    return env.get_template("report.html.j2").render(findings=findings, counts=counts, steps=steps)
