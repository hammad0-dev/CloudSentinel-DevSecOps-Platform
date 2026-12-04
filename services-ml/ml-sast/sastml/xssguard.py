"""Deterministic post-model guard for CWE-79 (cross-site scripting) findings in JavaScript.

The model scores a whole unit (function or top-level code) and can flag one that builds a page only with the safe DOM
API (createElement, textContent, ...). This guard re-reads the unit with a real parser (tree-sitter) and returns one of:

* ``("safe-dom", why)``: the unit writes to the DOM, and every write goes through a safe sink: ``textContent``,
  ``innerText``, ``createElement`` / ``createTextNode`` with a constant tag, ``setAttribute`` with a constant,
  non-event attribute name, ``classList``, ``className``, ``value`` and the node-insertion calls ``append``,
  ``appendChild``, ``replaceChildren``, ``prepend``, ``insertBefore``. No dangerous sink appears anywhere in the unit;
* ``("unsafe", why)``: a dangerous sink appears (``innerHTML``, ``outerHTML``, ``insertAdjacentHTML``,
  ``document.write``, ``eval``, ``new Function``, ``setTimeout`` / ``setInterval`` with a string, ``src`` / ``href`` /
  ``action`` set from anything but a constant, ``setAttribute`` with an ``on*`` or non-constant name, jQuery ``.html()``
  or any jQuery call, an HTTP response written from a variable, HTML text assembled from variables, ...);
* ``("unknown", why)``: anything the guard cannot prove (no recognized DOM write in the unit, a unit that does not
  parse, tree-sitter missing, a language other than JavaScript).

Only ``safe-dom`` lets the caller downgrade the finding. ``unsafe`` and ``unknown`` keep it exactly as the model
reported it. The guard never adds findings and never touches other CWEs. It does not change or retrain the model.
Deliberately conservative: a single dangerous sink anywhere in the unit keeps the finding, even a harmless one
(``el.innerHTML = ''``).
"""
import re

__all__ = ["review"]

SAFE, UNSAFE, UNKNOWN = "safe-dom", "unsafe", "unknown"

# Property or method names that parse text as HTML or script. Any occurrence (read, write, call, object key) keeps the finding.
DANGEROUS_NAMES = {
    "innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc", "createContextualFragment", "parseFromString", "setHTMLUnsafe",
    "dangerouslySetInnerHTML", "__html", "execScript", "unsafeHTML", "trustAsHtml", "insertHTML",
}
DANGEROUS_PREFIX = re.compile(r"^bypassSecurityTrust")
# Properties that load a URL or code: only a constant may be assigned.
URL_PROPS = {"src", "href", "action", "formAction", "formaction", "data", "codebase", "poster", "background", "cite", "ping", "xlinkHref", "text"}
URL_ATTRS = {"src", "href", "action", "formaction", "data", "codebase", "poster", "background", "cite", "ping", "xlink:href", "srcdoc"}
BAD_SCHEME = re.compile(r"^\s*(javascript|data|vbscript):", re.I)
TIMER_CALLS = {"setTimeout", "setInterval", "setImmediate"}
RESPONSE_WRITES = {"send", "write", "end", "writeHead"}
DANGEROUS_ELEMENTS = {"script"}
HTML_TEXT = re.compile(r"<\s*[A-Za-z!/]")

# Safe sinks. Property writes:
SAFE_WRITES = {"textContent", "innerText", "className", "value"}
# ... and calls (the callee's property name):
SAFE_CALLS = {"createElement", "createElementNS", "createTextNode", "createDocumentFragment", "append", "appendChild", "replaceChildren", "prepend",
              "insertBefore", "insertAdjacentText", "insertAdjacentElement", "removeChild", "removeAttribute", "remove", "replaceWith", "after", "before"}
CLASSLIST_CALLS = {"add", "remove", "toggle", "replace"}

_PARSER = None


def _parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_javascript as tsjs
            from tree_sitter import Language, Parser
            _PARSER = Parser(Language(tsjs.language()))
        except Exception:  # no tree-sitter: the guard abstains (findings stay)
            _PARSER = False
    return _PARSER


class _NoParser(Exception):
    pass


class _Js:
    def __init__(self, source):
        p = _parser()
        if not p:
            raise _NoParser()
        self.src = source.encode("utf-8")
        self.root = p.parse(self.src).root_node
        self._consts = None
        self._functions = None

    # ---- helpers ------------------------------------------------------------------------------------------
    def t(self, n):
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def walk(self, node=None):
        stack = [node or self.root]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.children))

    def consts(self):
        """Names declared once with a constant value and never reassigned anywhere in the file."""
        if self._consts is None:
            declared, assigned = {}, set()
            for n in self.walk():
                if n.type == "variable_declarator":
                    name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                    if name is not None and name.type == "identifier" and value is not None:
                        key = self.t(name)
                        declared[key] = value if key not in declared else None  # declared twice: not trusted
                elif n.type in ("assignment_expression", "augmented_assignment_expression"):
                    left = n.child_by_field_name("left")
                    if left is not None and left.type == "identifier":
                        assigned.add(self.t(left))
                elif n.type == "update_expression":
                    assigned.add(self.t(n).strip("+-; "))
            self._consts = {k: v for k, v in declared.items() if v is not None and k not in assigned}
        return self._consts

    def is_const(self, n, depth=0):
        """A value no request can influence: literals, constant concatenation, a template without ${}, a constant name."""
        if n is None or depth > 8:
            return False
        ty = n.type
        if ty in ("string", "number", "true", "false", "null", "undefined", "regex"):
            return True
        if ty == "template_string":
            return not any(c.type == "template_substitution" for c in n.children)
        if ty == "parenthesized_expression":
            return all(self.is_const(c, depth + 1) for c in n.named_children)
        if ty == "binary_expression":
            return self.t(n.child_by_field_name("operator") or n) == "+" and self.is_const(n.child_by_field_name("left"), depth + 1) and self.is_const(n.child_by_field_name("right"), depth + 1)
        if ty == "ternary_expression":
            return self.is_const(n.child_by_field_name("consequence"), depth + 1) and self.is_const(n.child_by_field_name("alternative"), depth + 1)
        if ty == "identifier":
            if self.t(n) == "undefined":
                return True
            value = self.consts().get(self.t(n))
            return value is not None and self.is_const(value, depth + 1)
        return False

    def const_text(self, n):
        """Best-effort text of a constant string (for scheme and attribute-name checks)."""
        if n is None:
            return ""
        if n.type == "identifier":
            v = self.consts().get(self.t(n))
            return self.const_text(v) if v is not None else ""
        if n.type == "string":
            return self.t(n)[1:-1]
        if n.type == "template_string":
            return self.t(n)[1:-1]
        if n.type == "binary_expression":
            return self.const_text(n.child_by_field_name("left")) + self.const_text(n.child_by_field_name("right"))
        if n.type == "parenthesized_expression" and n.named_children:
            return self.const_text(n.named_children[0])
        return ""

    def callee(self, call):
        f = call.child_by_field_name("function")
        if f is None:
            return None, None, None
        if f.type == "member_expression":
            prop, obj = f.child_by_field_name("property"), f.child_by_field_name("object")
            return (self.t(prop) if prop is not None else None), (self.t(obj) if obj is not None else ""), self.t(f)
        return self.t(f), "", self.t(f)

    def args(self, call):
        a = call.child_by_field_name("arguments")
        return [c for c in a.named_children if c.type != "comment"] if a is not None and a.type == "arguments" else []

    def function_names(self):
        if self._functions is None:
            names = set()
            for d in self.walk():
                if d.type in ("function_declaration", "generator_function_declaration") and d.child_by_field_name("name") is not None:
                    names.add(self.t(d.child_by_field_name("name")))
                elif d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                    v = d.child_by_field_name("value")
                    if v is not None and v.type in ("arrow_function", "function_expression", "function"):
                        names.add(self.t(d.child_by_field_name("name")))
            self._functions = names
        return self._functions

    def is_function(self, n):
        if n is None:
            return False
        if n.type in ("arrow_function", "function_expression", "function", "generator_function"):
            return True
        return n.type == "identifier" and self.t(n) in self.function_names()  # a function declared in this file

    # ---- the review ---------------------------------------------------------------------------------------
    def review(self, lines):
        nodes = [n for n in self.walk() if n.start_point[0] + 1 in lines]
        if not nodes:
            return UNKNOWN, "the unit has no code to check"
        if any(n.type == "ERROR" or n.is_missing for n in nodes):
            return UNKNOWN, "the unit does not parse"
        bad = self._dangerous(nodes)
        if bad:
            return UNSAFE, bad
        sinks = self._safe_sinks(nodes)
        if not sinks:
            return UNKNOWN, "no DOM write recognized in this unit"
        return SAFE, "writes to the DOM only through " + ", ".join(sorted(sinks))

    def _dangerous(self, nodes):
        for n in nodes:
            ty = n.type
            if ty in ("property_identifier", "identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
                name = self.t(n)
                if name in DANGEROUS_NAMES or DANGEROUS_PREFIX.match(name):
                    return f"uses {name}"
            if ty == "string" and self.t(n)[1:-1] in DANGEROUS_NAMES:  # el['innerHTML'] = x, {"innerHTML": x}
                return f"uses {self.t(n)[1:-1]}"
            if ty == "call_expression":
                r = self._dangerous_call(n)
                if r:
                    return r
            elif ty == "new_expression":
                c = n.child_by_field_name("constructor")
                if c is not None and self.t(c) in ("Function",):
                    return "new Function (code from a string)"
            elif ty in ("assignment_expression", "augmented_assignment_expression"):
                r = self._dangerous_assignment(n)
                if r:
                    return r
            elif ty == "pair":
                key, value = n.child_by_field_name("key"), n.child_by_field_name("value")
                k = self.t(key).strip("'\"`") if key is not None else ""
                if (k in URL_PROPS - {"text", "data"} or k.lower().startswith("on")) and not self.is_const(value) and not self.is_function(value):
                    return f"object property {k} set from a variable"
            elif ty in ("binary_expression", "template_string"):
                r = self._html_text(n)
                if r:
                    return r
        return None

    def _html_text(self, n):
        """HTML markup assembled from variables (string +, template ${}) anywhere in the unit."""
        if n.type == "template_string":
            if not any(c.type == "template_substitution" for c in n.children):
                return None
            frag = " ".join(self.t(c) for c in n.children if c.type == "string_fragment")
            return "HTML text built with ${} interpolation" if HTML_TEXT.search(frag) else None
        if self.t(n.child_by_field_name("operator") or n) != "+" or self.is_const(n):
            return None
        parts, stack = [], [n]
        while stack:
            x = stack.pop()
            if x.type == "binary_expression" and self.t(x.child_by_field_name("operator") or x) == "+":
                stack.extend([x.child_by_field_name("left"), x.child_by_field_name("right")])
            elif x is not None and x.type in ("string", "template_string"):
                parts.append(self.t(x))
            elif x is not None and x.type == "parenthesized_expression":
                stack.extend(x.named_children)
        return "HTML text built by string concatenation" if any(HTML_TEXT.search(p) for p in parts) else None

    def _dangerous_call(self, call):
        name, obj, full = self.callee(call)
        args = self.args(call)
        first = args[0] if args else None
        if name == "eval" and not obj:
            return "eval"
        if name == "Function" and not obj:
            return "Function (code from a string)"
        if name in ("write", "writeln") and obj.endswith("document"):
            return f"document.{name}"
        if name == "html" and obj:
            return "jQuery .html()"
        if name in ("$", "jQuery") and not obj:
            return "jQuery (HTML parsing cannot be ruled out)"
        if name == "execCommand" and first is not None and "insertHTML" in self.t(first):
            return "execCommand insertHTML"
        if name in TIMER_CALLS and first is not None and not self.is_function(first) and not (first.type == "call_expression" and self.callee(first)[0] == "bind"):
            return f"{name} with a string or a non-function argument"
        if name in RESPONSE_WRITES and obj and not obj.endswith("document") and first is not None and not self.is_const(first):
            return f"HTTP response written from a variable ({name})"
        if name == "open" and obj in ("window", "self") and first is not None and not self.is_const(first):
            return "window.open from a variable"
        if name in ("assign", "replace") and obj.endswith("location") and first is not None and not self.is_const(first):
            return f"location.{name} from a variable"
        if name in ("createElement", "createElementNS") and args:
            tag = args[-1] if name == "createElementNS" else args[0]
            if not self.is_const(tag):
                return f"{name} with a non-constant tag"
            if self.const_text(tag).strip().lower() in DANGEROUS_ELEMENTS:
                return "createElement('script')"
        if name in ("setAttribute", "setAttributeNS") and len(args) >= 2:
            attr, value = args[-2], args[-1]
            if not self.is_const(attr):
                return "setAttribute with a non-constant attribute name"
            a = self.const_text(attr).strip()
            if a.lower().startswith("on"):
                return f"setAttribute('{a}', ...) (event handler)"
            if a.lower() in URL_ATTRS and (not self.is_const(value) or BAD_SCHEME.match(self.const_text(value))):
                return f"setAttribute('{a}', ...) from a variable"
        return None

    def _dangerous_assignment(self, n):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None:
            return None
        if left.type == "subscript_expression":
            idx = left.child_by_field_name("index")
            if idx is not None and not self.is_const(idx):
                return "assignment to a computed property name"
            prop = self.const_text(idx)
        elif left.type == "member_expression":
            p = left.child_by_field_name("property")
            prop = self.t(p) if p is not None else ""
        elif left.type == "identifier":
            prop = self.t(left)
            if prop != "location":
                return None
        else:
            return None
        if prop.lower().startswith("on") and len(prop) > 2:
            return None if self.is_function(right) else f"{prop} handler set from a non-function"
        if prop in URL_PROPS or prop == "location":
            if not self.is_const(right) or BAD_SCHEME.match(self.const_text(right)):
                return f"{prop} set from a variable"
        return None

    def _safe_sinks(self, nodes):
        sinks = set()
        for n in nodes:
            if n.type in ("assignment_expression", "augmented_assignment_expression"):
                left = n.child_by_field_name("left")
                if left is not None and left.type == "member_expression":
                    p = left.child_by_field_name("property")
                    if p is not None and self.t(p) in SAFE_WRITES:
                        sinks.add(self.t(p))
            elif n.type == "call_expression":
                name, obj, _ = self.callee(n)
                if name in SAFE_CALLS and obj:
                    sinks.add(name)
                elif name == "setAttribute":
                    sinks.add("setAttribute (constant names)")
                elif name in CLASSLIST_CALLS and obj.endswith("classList"):
                    sinks.add("classList")
        return sinks


def review(lang, source, unit):
    """Verdict for the CWE-79 finding on ``unit`` (an extract.Unit) of ``source``: (verdict, reason)."""
    if lang != "javascript":
        return UNKNOWN, "language not supported by the guard"
    try:
        lines = set(unit.meta.get("lines") or range(unit.start_line, unit.end_line + 1))
        return _Js(source).review(lines)
    except _NoParser:
        return UNKNOWN, "tree-sitter is not installed"
    except RecursionError:
        return UNKNOWN, "the code is too deeply nested to check"
    except (SyntaxError, ValueError):
        return UNKNOWN, "the file does not parse"
