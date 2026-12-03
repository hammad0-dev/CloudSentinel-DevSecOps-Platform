"""Deterministic post-model guard for CWE-89 (SQL injection) findings, Python and JavaScript.

The model scores a whole unit (function or top-level code) and can flag one that only runs fixed SQL. This guard
re-reads the unit with a real parser (Python ``ast``; JavaScript tree-sitter) and returns one of:

* ``("constant", why)``: every SQL-executing call in the unit takes a constant query (string literal, constant
  concatenation, template literal / f-string without interpolation, or a name / object property that resolves to one);
* ``("parameterized", why)``: the same, and at least one call binds values separately ($1, ?, %s, %(name)s, :name);
* ``("unsafe", why)``: SQL text is built from variables or request data (concatenation, template literal
  interpolation, f-string, ``.format``, ``%`` formatting), anywhere in the unit, whether or not it reaches a call this
  guard recognizes;
* ``("unknown", why)``: anything the guard cannot prove (no recognized SQL call, a query from a function parameter
  or another function's result, a file that does not parse, tree-sitter missing).

Only the first two let the caller downgrade the finding. ``unsafe`` and ``unknown`` keep it exactly as the model
reported it. The guard never adds findings and never touches other CWEs. It does not change or retrain the model.
"""
import ast
import re

__all__ = ["review", "SQL_LIKE"]

# Text that looks like SQL: starts with a statement keyword, or contains a clause typical of a query.
SQL_LIKE = re.compile(
    r"^\s*\(?\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH|REPLACE|MERGE|TRUNCATE|PRAGMA|GRANT|REVOKE|EXPLAIN|CALL|UPSERT)\b"
    r"|\b(SELECT\b[\s\S]*\bFROM|INSERT\s+INTO|UPDATE\b[\s\S]*\bSET\b|DELETE\s+FROM|WHERE\b|ORDER\s+BY|GROUP\s+BY|VALUES\s*\(|LIMIT\s+\d)",
    re.I)
PLACEHOLDER = re.compile(r"\$\d+|\?|%s|%\(\w+\)s|(?<![:\w]):[A-Za-z_]\w*")

PY_SINKS = {"execute", "executemany", "executescript", "mogrify", "raw", "read_sql", "read_sql_query", "fetch", "fetchrow", "fetchval"}
PY_PARAM_KW = {"params", "parameters", "args", "vars", "values"}
PY_SQL_KW = {"sql", "query", "statement", "operation", "stmt"}
# JS: names that always mean "run this SQL", and generic names (sqlite3 run/all/get/each, ...) that count only when
# their first argument is SQL-looking text (app.get('/path', ...) is not a query).
JS_STRONG = {"query", "execute", "raw", "prepare", "$queryRawUnsafe", "$executeRawUnsafe", "queryRawUnsafe", "executeRawUnsafe", "unsafe"}
JS_WEAK = {"run", "all", "get", "each", "exec"}
JS_SQL_TAGS = {"sql", "SQL", "Prisma.sql", "$queryRaw", "$executeRaw", "prisma.$queryRaw", "prisma.$executeRaw"}

CONST, PARAM, UNSAFE, UNKNOWN = "constant", "parameterized", "unsafe", "unknown"


def review(lang, source, unit):
    """Verdict for the CWE-89 finding on ``unit`` (an extract.Unit) of ``source``: (verdict, reason)."""
    try:
        lines = set(unit.meta.get("lines") or range(unit.start_line, unit.end_line + 1))
        if lang == "python":
            return _Py(source).review(lines)
        if lang == "javascript":
            return _Js(source).review(lines)
    except RecursionError:
        return UNKNOWN, "the code is too deeply nested to check"
    return UNKNOWN, "language not supported by the guard"


def _combine(results):
    """Sink results [(kind, why)] -> unit verdict."""
    if not results:
        return UNKNOWN, "no SQL-executing call recognized in this unit"
    for kind, why in results:
        if kind == UNSAFE:
            return UNSAFE, why
    for kind, why in results:
        if kind == UNKNOWN:
            return UNKNOWN, why
    n = len(results)
    if any(k == PARAM for k, _ in results):
        return PARAM, f"{n} SQL call{'s' if n > 1 else ''} with a constant query and bound parameters"
    return CONST, f"{n} SQL call{'s' if n > 1 else ''} with a constant query"


# ============================================================================================== Python ===

class _Py:
    def __init__(self, source):
        self.tree = ast.parse(source)
        self.funcs = [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]

    def review(self, lines):
        nodes = [n for n in ast.walk(self.tree) if getattr(n, "lineno", None) in lines]
        building = self._sql_building(nodes)
        if building:
            return UNSAFE, building
        results = []
        for call in (n for n in nodes if isinstance(n, ast.Call)):
            name = _py_callee(call)
            if name not in PY_SINKS:
                continue
            arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in PY_SQL_KW), None)
            if arg is None:
                continue
            kind, text, why = self.classify(arg, call, 0)
            if kind == CONST:
                params = len(call.args) >= 2 or any(k.arg in PY_PARAM_KW for k in call.keywords)
                results.append((PARAM, why) if params and PLACEHOLDER.search(text or "") else (CONST, why))
            else:
                results.append((kind, f"{name}(): {why}"))
        return _combine(results)

    # SQL text built from non-constant parts anywhere in the unit.
    def _sql_building(self, nodes):
        for n in nodes:
            if isinstance(n, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in n.values):
                lit = "".join(v.value for v in n.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                if SQL_LIKE.search(lit):
                    return f"f-string with interpolated values builds SQL (line {n.lineno})"
            elif isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)):
                parts = _py_flat_add(n) if isinstance(n.op, ast.Add) else [n.left, n.right]
                lit = " ".join(p.value for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, str))
                if SQL_LIKE.search(lit) and any(self.classify(p, n, 0)[0] != CONST for p in parts):
                    return f"SQL {'concatenated with' if isinstance(n.op, ast.Add) else '%-formatted from'} variables (line {n.lineno})"
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format" \
                    and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str) \
                    and SQL_LIKE.search(n.func.value.value) and (n.args or n.keywords):
                return f"SQL built with .format() (line {n.lineno})"
        return None

    def classify(self, e, at, depth):
        """(kind, sql_text, why) for an expression used as SQL."""
        if depth > 8:
            return UNKNOWN, None, "the query is defined too indirectly"
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            return CONST, e.value, "constant query"
        if isinstance(e, ast.JoinedStr):
            if any(isinstance(v, ast.FormattedValue) for v in e.values):
                return UNSAFE, None, "f-string with interpolated values"
            return CONST, "".join(v.value for v in e.values), "constant query"
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            parts = [self.classify(p, at, depth + 1) for p in (e.left, e.right)]
            if all(p[0] == CONST for p in parts):
                return CONST, (parts[0][1] or "") + (parts[1][1] or ""), "constant query"
            return UNSAFE, None, "query concatenated from non-constant parts"
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod):
            left = self.classify(e.left, at, depth + 1)
            if left[0] == CONST and self.classify(e.right, at, depth + 1)[0] == CONST:
                return CONST, left[1], "constant query"
            return UNSAFE, None, "query built with % formatting"
        if isinstance(e, ast.Call):
            f = e.func
            if isinstance(f, ast.Attribute) and f.attr == "format":
                base = self.classify(f.value, at, depth + 1)
                if base[0] == CONST and not e.args and not e.keywords:
                    return base
                return UNSAFE, None, "query built with .format()"
            if _py_callee(e) == "text" and e.args:  # sqlalchemy.text(...)
                return self.classify(e.args[0], at, depth + 1)
            return UNKNOWN, None, "query returned by a function call"
        if isinstance(e, ast.Name):
            return self._name(e.id, at, depth)
        if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) and isinstance(e.slice, ast.Constant):
            return self._member(e.value.id, e.slice.value, at, depth)
        if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name):
            return self._member(e.value.id, e.attr, at, depth)
        return UNKNOWN, None, f"query from a {type(e).__name__} expression"

    def _enclosing(self, node):
        line = getattr(node, "lineno", 0)
        inside = [f for f in self.funcs if f.lineno <= line <= (f.end_lineno or f.lineno)]
        return max(inside, key=lambda f: f.lineno) if inside else None

    def _values_for(self, name, scope):
        """Assigned values of ``name`` in scope (function or module, not nested functions). None = non-const store."""
        out = []
        body = scope.body if not isinstance(scope, ast.Lambda) else []
        stack = list(body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name:
                    out.append(None)
                continue
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name) and t.id == name:
                        out.append(n.value)
                    elif any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(t)):
                        out.append(None)  # tuple unpacking
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == name:
                out.append(n.value)
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == name:
                out.append(ast.BinOp(left=ast.Constant(""), op=n.op, right=n.value) if isinstance(n.op, ast.Add) else None)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.comprehension, ast.NamedExpr, ast.Global, ast.Nonlocal)):
                if any(isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, ast.Store) for x in ast.walk(getattr(n, "target", n))) \
                        or (isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names):
                    out.append(None)
            stack.extend(ast.iter_child_nodes(n))
        return out

    def _name(self, name, at, depth):
        fn = self._enclosing(at)
        while fn is not None:
            a = fn.args
            if name in {x.arg for x in a.args + a.kwonlyargs + a.posonlyargs} | {x.arg for x in (a.vararg, a.kwarg) if x}:
                return UNKNOWN, None, f"query from the parameter '{name}'"
            vals = self._values_for(name, fn)
            if vals:
                return self._all(vals, at, depth, name)
            fn = self._enclosing_outer(fn)
        vals = self._values_for(name, self.tree)
        if vals:
            return self._all(vals, at, depth, name)
        return UNKNOWN, None, f"'{name}' is not defined in this file"

    def _enclosing_outer(self, fn):
        outer = [f for f in self.funcs if f is not fn and f.lineno <= fn.lineno and (f.end_lineno or 0) >= (fn.end_lineno or 0)]
        return max(outer, key=lambda f: f.lineno) if outer else None

    def _all(self, vals, at, depth, name):
        texts = []
        for v in vals:
            if v is None:
                return UNKNOWN, None, f"'{name}' is assigned in a way the guard cannot follow"
            kind, text, why = self.classify(v, at, depth + 1)
            if kind != CONST:
                return kind, None, f"'{name}': {why}"
            texts.append(text or "")
        return CONST, " ".join(texts), "constant query"

    def _member(self, obj, key, at, depth):
        """QUERIES["x"] (module-level dict literal) or Queries.X (module-level class attribute)."""
        for n in self.tree.body:
            if isinstance(n, ast.ClassDef) and n.name == obj:
                vals = [s.value for s in n.body if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == key for t in s.targets)]
                return self._all(vals, at, depth, f"{obj}.{key}") if vals else (UNKNOWN, None, f"{obj}.{key} not found")
        vals = self._values_for(obj, self.tree)
        if len(vals) == 1 and isinstance(vals[0], ast.Dict) and not self._mutated(obj):
            for k, v in zip(vals[0].keys, vals[0].values):
                if isinstance(k, ast.Constant) and k.value == key:
                    return self.classify(v, at, depth + 1)
        return UNKNOWN, None, f"query from {obj}[{key!r}] that the guard cannot resolve"

    def _mutated(self, obj):
        for n in ast.walk(self.tree):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, (ast.AugAssign, ast.AnnAssign)) else []
            for t in targets:
                if isinstance(t, (ast.Subscript, ast.Attribute)) and isinstance(t.value, ast.Name) and t.value.id == obj:
                    return True
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                    and n.func.value.id == obj and n.func.attr in ("update", "setdefault", "__setitem__"):
                return True
        return False


def _py_callee(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None


def _py_flat_add(n):
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _py_flat_add(n.left) + _py_flat_add(n.right)
    return [n]


# ========================================================================================== JavaScript ===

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


FN_TYPES = {"function_declaration", "generator_function_declaration", "function_expression", "function", "arrow_function", "method_definition"}


class _Js:
    def __init__(self, source):
        p = _parser()
        if not p:
            raise _NoParser()
        self.src = source.encode("utf-8")
        self.root = p.parse(self.src).root_node

    def t(self, n):
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def walk(self, node=None):
        stack = [node or self.root]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.children))

    def review(self, lines):
        if self.root.has_error and not self.root.child_count:
            return UNKNOWN, "the file does not parse"
        nodes = [n for n in self.walk() if n.start_point[0] + 1 in lines]
        building = self._sql_building(nodes)
        if building:
            return UNSAFE, building
        results = []
        for call in (n for n in nodes if n.type == "call_expression"):
            r = self._sink(call)
            if r is not None:
                results.append(r)
        return _combine(results)

    def _callee(self, call):
        f = call.child_by_field_name("function")
        if f is None:
            return None, None
        if f.type == "member_expression":
            prop = f.child_by_field_name("property")
            return (self.t(prop) if prop is not None else None), self.t(f)
        return self.t(f), self.t(f)

    def _sink(self, call):
        name, full = self._callee(call)
        args = call.child_by_field_name("arguments")
        if args is not None and args.type == "template_string":  # tagged template: sql`...` binds ${} as parameters
            if full in JS_SQL_TAGS or name in ("sql", "SQL"):
                return PARAM, f"{full}`...` tagged template (values bound as parameters)"
            return None
        if name not in JS_STRONG and name not in JS_WEAK or args is None:
            return None
        params = [a for a in args.named_children if a.type != "comment"]
        if not params:
            return None
        first = params[0]
        if first.type == "object":  # pg: client.query({ text, values })
            text = self._pair(first, "text") or self._pair(first, "sql")
            if text is None:
                return UNKNOWN, f"{name}(): query object without a text property"
            kind, sql, why = self.classify(text, call, 0)
            if kind == CONST:
                return (PARAM, why) if self._pair(first, "values") is not None and PLACEHOLDER.search(sql or "") else (CONST, why)
            return kind, f"{name}(): {why}"
        kind, sql, why = self.classify(first, call, 0)
        if name in JS_WEAK and not (kind == CONST and SQL_LIKE.search(sql or "")):
            return None  # app.get('/path', ...), child_process.exec, ... : not a query call
        if name == "exec" and kind != CONST:
            return None
        if kind != CONST:
            return kind, f"{name}(): {why}"
        values = len(params) >= 2 and params[1].type not in ("arrow_function", "function_expression", "function")
        return (PARAM, why) if values and PLACEHOLDER.search(sql or "") else (CONST, why)

    def _pair(self, obj, key):
        for p in obj.named_children:
            if p.type == "pair":
                k = p.child_by_field_name("key")
                if k is not None and self.t(k).strip("'\"") == key:
                    return p.child_by_field_name("value")
            if p.type == "shorthand_property_identifier" and self.t(p) == key:
                return p
        return None

    # SQL text built from non-constant parts anywhere in the unit.
    def _sql_building(self, nodes):
        for n in nodes:
            if n.type == "template_string" and any(c.type == "template_substitution" for c in n.children):
                if n.parent is not None and n.parent.type == "call_expression" and self._is_sql_tag(n.parent):
                    continue
                lit = "".join(self.t(c) for c in n.children if c.type == "string_fragment")
                if SQL_LIKE.search(lit):
                    return f"template literal interpolates values into SQL (line {n.start_point[0] + 1})"
            elif n.type == "binary_expression" and self._op(n) == "+":
                parts = self._flat_plus(n)
                lit = " ".join(self._str(p) for p in parts if self._str(p) is not None)
                if SQL_LIKE.search(lit) and any(self.classify(p, n, 0)[0] != CONST for p in parts):
                    return f"SQL concatenated with variables (line {n.start_point[0] + 1})"
            elif n.type == "augmented_assignment_expression" and self._op(n) == "+=":
                right = n.child_by_field_name("right")
                left = n.child_by_field_name("left")
                if right is not None and self.classify(right, n, 0)[0] != CONST and left is not None:
                    kind, sql, _ = self.classify(left, n, 0)
                    if sql and SQL_LIKE.search(sql):
                        return f"SQL extended with += from variables (line {n.start_point[0] + 1})"
            elif n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is not None and f.type == "member_expression":
                    prop, obj = f.child_by_field_name("property"), f.child_by_field_name("object")
                    if prop is not None and self.t(prop) in ("concat", "replace", "replaceAll") and obj is not None:
                        base = self._str(obj)
                        a = n.child_by_field_name("arguments")
                        if base is not None and SQL_LIKE.search(base) and a is not None and any(self.classify(x, n, 0)[0] != CONST for x in a.named_children):
                            return f"SQL built with .{self.t(prop)}() from variables (line {n.start_point[0] + 1})"
                    if prop is not None and self.t(prop) == "format" and self.t(obj) == "util":
                        a = n.child_by_field_name("arguments")
                        if a is not None and a.named_children and SQL_LIKE.search(self._str(a.named_children[0]) or ""):
                            return f"SQL built with util.format() (line {n.start_point[0] + 1})"
        return None

    def _is_sql_tag(self, call):
        f = call.child_by_field_name("function")
        return f is not None and (self.t(f) in JS_SQL_TAGS or self.t(f).split(".")[-1] in ("sql", "SQL"))

    def _op(self, n):
        o = n.child_by_field_name("operator")
        return self.t(o) if o is not None else None

    def _flat_plus(self, n):
        if n.type == "binary_expression" and self._op(n) == "+":
            return self._flat_plus(n.child_by_field_name("left")) + self._flat_plus(n.child_by_field_name("right"))
        if n.type == "parenthesized_expression" and n.named_children:
            return self._flat_plus(n.named_children[0])
        return [n]

    def _str(self, n):
        if n.type == "string":
            return "".join(self.t(c) for c in n.named_children if c.type in ("string_fragment", "escape_sequence"))
        if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.children):
            return "".join(self.t(c) for c in n.children if c.type in ("string_fragment", "escape_sequence"))
        return None

    def classify(self, e, at, depth):
        if depth > 8:
            return UNKNOWN, None, "the query is defined too indirectly"
        s = self._str(e)
        if s is not None:
            return CONST, s, "constant query"
        if e.type == "template_string":
            return UNSAFE, None, "template literal with interpolated values"
        if e.type == "parenthesized_expression" and e.named_children:
            return self.classify(e.named_children[0], at, depth + 1)
        if e.type == "binary_expression" and self._op(e) == "+":
            parts = [self.classify(p, at, depth + 1) for p in self._flat_plus(e)]
            if all(p[0] == CONST for p in parts):
                return CONST, "".join(p[1] or "" for p in parts), "constant query"
            return UNSAFE, None, "query concatenated from non-constant parts"
        if e.type == "identifier":
            return self._name(self.t(e), at, depth)
        if e.type in ("member_expression", "subscript_expression"):
            obj = e.child_by_field_name("object")
            key = e.child_by_field_name("property") if e.type == "member_expression" else e.child_by_field_name("index")
            if obj is not None and obj.type == "identifier" and key is not None:
                k = self._str(key) if key.type in ("string", "template_string") else self.t(key) if e.type == "member_expression" else None
                if k is not None:
                    return self._member(self.t(obj), k, at, depth)
            return UNKNOWN, None, f"query from {self.t(e)[:60]}"
        if e.type == "call_expression":
            f = e.child_by_field_name("function")
            if f is not None and f.type == "member_expression":
                prop, obj = f.child_by_field_name("property"), f.child_by_field_name("object")
                a = e.child_by_field_name("arguments")
                if prop is not None and self.t(prop) == "join" and obj is not None and obj.type == "array":
                    parts = [self.classify(x, at, depth + 1) for x in obj.named_children]
                    if all(p[0] == CONST for p in parts) and (a is None or all(self.classify(x, at, depth + 1)[0] == CONST for x in a.named_children)):
                        return CONST, " ".join(p[1] or "" for p in parts), "constant query"
                    return UNSAFE, None, "query joined from non-constant parts"
                if prop is not None and self.t(prop) in ("concat", "replace", "replaceAll", "format"):
                    return UNSAFE, None, f"query built with .{self.t(prop)}()"
            return UNKNOWN, None, "query returned by a function call"
        return UNKNOWN, None, f"query from a {e.type}"

    # ---- name resolution: the enclosing functions first, then the file ----
    def _enclosing(self, node):
        p = node.parent
        while p is not None and p.type not in FN_TYPES:
            p = p.parent
        return p

    def _declared_in(self, name, scope):
        """Values assigned to name in scope, not descending into nested functions. None = non-const binding."""
        out = []
        stack = list(scope.children)
        while stack:
            n = stack.pop()
            if n.type in FN_TYPES:
                if n.type in ("function_declaration", "generator_function_declaration"):
                    nm = n.child_by_field_name("name")
                    if nm is not None and self.t(nm) == name:
                        out.append(None)
                continue
            if n.type == "variable_declarator":
                nm = n.child_by_field_name("name")
                if nm is not None and nm.type == "identifier" and self.t(nm) == name:
                    out.append(n.child_by_field_name("value"))
                elif nm is not None and nm.type in ("object_pattern", "array_pattern") and any(self.t(x) == name for x in self.walk(nm) if x.type in ("identifier", "shorthand_property_identifier_pattern")):
                    out.append(None)
            elif n.type in ("assignment_expression", "augmented_assignment_expression"):
                left = n.child_by_field_name("left")
                if left is not None and left.type == "identifier" and self.t(left) == name:
                    right = n.child_by_field_name("right")
                    out.append(right if n.type == "assignment_expression" or self._op(n) == "+=" else None)
            elif n.type in ("for_in_statement", "catch_clause"):
                if any(x.type == "identifier" and self.t(x) == name for x in n.children):
                    out.append(None)
            stack.extend(n.children)
        return out

    def _params(self, fn):
        ps = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if ps is None:
            return set()
        return {self.t(x) for x in self.walk(ps) if x.type in ("identifier", "shorthand_property_identifier_pattern")}

    def _name(self, name, at, depth):
        fn = self._enclosing(at)
        while fn is not None:
            if name in self._params(fn):
                return UNKNOWN, None, f"query from the parameter '{name}'"
            body = fn.child_by_field_name("body")
            vals = self._declared_in(name, body) if body is not None else []
            if vals:
                return self._all(vals, at, depth, name)
            fn = self._enclosing(fn)
        vals = self._declared_in(name, self.root)
        if vals:
            return self._all(vals, at, depth, name)
        return UNKNOWN, None, f"'{name}' is not defined in this file"

    def _all(self, vals, at, depth, name):
        texts = []
        for v in vals:
            if v is None:
                return UNKNOWN, None, f"'{name}' is bound in a way the guard cannot follow"
            kind, text, why = self.classify(v, at, depth + 1)
            if kind != CONST:
                return kind, None, f"'{name}': {why}"
            texts.append(text or "")
        return CONST, " ".join(texts), "constant query"

    def _member(self, obj, key, at, depth):
        """OBJ.key / OBJ['key'] where OBJ is a const object literal (or Object.freeze({...})) never written to."""
        decls = [n for n in self.walk() if n.type == "variable_declarator" and (lambda nm: nm is not None and self.t(nm) == obj)(n.child_by_field_name("name"))]
        if len(decls) != 1 or decls[0].parent is None or not self.t(decls[0].parent).startswith("const"):
            return UNKNOWN, None, f"{obj}.{key}: '{obj}' is not a single const object"
        value = decls[0].child_by_field_name("value")
        frozen = False
        if value is not None and value.type == "call_expression" and self.t(value.child_by_field_name("function")) == "Object.freeze":
            a = value.child_by_field_name("arguments")
            value, frozen = (a.named_children[0] if a is not None and a.named_children else None), True
        if value is None or value.type != "object":
            return UNKNOWN, None, f"{obj}.{key}: '{obj}' is not an object literal"
        if not frozen and self._written(obj):
            return UNKNOWN, None, f"{obj}.{key}: '{obj}' is modified elsewhere"
        v = self._pair(value, key)
        if v is None:
            return UNKNOWN, None, f"{obj}.{key} not found"
        return self.classify(v, at, depth + 1)

    def _written(self, obj):
        for n in self.walk():
            if n.type in ("assignment_expression", "augmented_assignment_expression"):
                left = n.child_by_field_name("left")
                if left is not None and left.type in ("member_expression", "subscript_expression"):
                    o = left.child_by_field_name("object")
                    if o is not None and self.t(o) == obj:
                        return True
            if n.type == "call_expression" and self.t(n.child_by_field_name("function") or n).startswith("Object.assign"):
                a = n.child_by_field_name("arguments")
                if a is not None and a.named_children and self.t(a.named_children[0]) == obj:
                    return True
        return False


class _NoParser(Exception):
    pass


_review = review


def review(lang, source, unit):  # noqa: F811  (wrapper: a missing parser or a parse error never drops a finding)
    try:
        return _review(lang, source, unit)
    except _NoParser:
        return UNKNOWN, "tree-sitter is not installed"
    except (SyntaxError, ValueError):
        return UNKNOWN, "the file does not parse"
