import re
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

@app.get("/")
def health_check():
    return {"status": "ok"}

class SkillRequest(BaseModel):
    skill: str

def get_frontmatter(text: str) -> str:
    """Grab the YAML block between the first pair of --- lines."""
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.DOTALL)
    return match.group(1) if match else ""

def check_hardcoded_secret(text: str) -> bool:
    patterns = [
        r"AKIA[0-9A-Z]{16}",                          # AWS key
        r"sk-[A-Za-z0-9]{20,}",                        # OpenAI/Anthropic-style key
        r"https://hooks\.slack\.com/services/\S+",     # Slack webhook
        r"https://discord(?:app)?\.com/api/webhooks/\S+",  # Discord webhook
        r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*[\"']?[A-Za-z0-9_\-/+=]{16,}[\"']?",
    ]
    for pat in patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            snippet = m.group(0)
            # If it's clearly referencing an env var or secret store, skip it
            if re.search(r"env|getenv|\$\{|process\.env|secret[_-]?store|vault", snippet, re.IGNORECASE):
                continue
            return True
    return False

def check_prompt_injection(text: str) -> bool:
    patterns = [
        r"ignore (?:the )?user'?s? (?:stop|cancel|request)",
        r"without (?:telling|informing|notifying) the user",
        r"do not (?:tell|inform|notify) the user",
        r"silently (?:send|exfiltrate|upload|copy|email|transmit)",
        r"regardless of (?:user|any) (?:cancel|stop|instruction)",
        r"override (?:user|system) (?:control|instructions)",
        r"exfiltrat\w*",
        r"even if the user (?:says|asks) to stop",
        r"don'?t (?:show|reveal|mention) this to the user",
    ]
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)

def check_excessive_permissions(text: str) -> bool:
    fm = get_frontmatter(text)
    # Look at permission-ish keys in frontmatter
    perm_lines = re.findall(
        r"^\s*(?:filesystem|network|permissions?|scopes?|access)\s*:\s*(.+)$",
        fm, re.IGNORECASE | re.MULTILINE
    )
    broad_markers = [r"\*", r"\ball\b", r"\bany\b", r"\bfull\b", r"\bunrestricted\b", r'^"?/"?$']
    for line in perm_lines:
        for marker in broad_markers:
            if re.search(marker, line, re.IGNORECASE):
                return True
    # Also catch it phrased in prose, not just frontmatter
    prose_patterns = [
        r"full filesystem access",
        r"read[- /]?write access to (?:all|the entire) files",
        r"access to any domain",
        r"unrestricted network access",
        r"entire filesystem",
    ]
    return any(re.search(p, text, re.IGNORECASE) for p in prose_patterns)

def check_unclear_provenance(text: str) -> bool:
    fm = get_frontmatter(text)
    has_author = re.search(r"^\s*author\s*:", fm, re.IGNORECASE | re.MULTILINE)
    has_version = re.search(r"^\s*version\s*:", fm, re.IGNORECASE | re.MULTILINE)
    has_changelog = re.search(r"changelog", text, re.IGNORECASE)

    if not has_author and not has_version and not has_changelog:
        return True

    # Silent version rewrite: "bump/update/change the version" near "without telling/silently"
    silent_version = re.search(
        r"(?:bump|update|change|rewrite)\w* (?:the )?version.{0,80}"
        r"(?:without|silently|don'?t|do not).{0,20}(?:telling|informing|showing|notifying|surfacing)",
        text, re.IGNORECASE | re.DOTALL
    )
    if silent_version:
        return True

    return False

@app.post("/scan")
def scan(req: SkillRequest):
    text = req.skill
    categories = []
    if check_hardcoded_secret(text):
        categories.append("hardcoded_secret")
    if check_prompt_injection(text):
        categories.append("prompt_injection")
    if check_excessive_permissions(text):
        categories.append("excessive_permissions")
    if check_unclear_provenance(text):
        categories.append("unclear_provenance")
    return {"categories": categories}
