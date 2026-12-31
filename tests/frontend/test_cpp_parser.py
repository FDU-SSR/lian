#!/usr/bin/env python3

import unittest

from tests import _bootstrap  # noqa: F401
from tests.frontend.test_langparser import assert_valid_gir_invariants, parse_stage1
from lian.config.constants import LIAN_INTERNAL


def _ops(rows, op):
    return [r for r in rows if r.get("operation") == op]


class TestCppParserClassesAndMethods(unittest.TestCase):
    def test_class_inheritance_access_and_member_initializers(self):
        code = """
class Base {
public:
    Base(int v) {}
};
class Derived : public Base {
    int secret = 1;
protected:
    int mid = 2;
public:
    static const int k = 5;
    int value = 10;
    Derived(int v) : Base(v), value(v) {}
    ~Derived() {}
    virtual void pure() = 0;
    int get() const noexcept { return this->value; }
    class Inner { public: int z; };
};
class ForwardOnly;
struct Point { int x; int y; int sum() { return x + y; } };
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-class")

        classes = {r["name"]: r for r in _ops(rows, "class_decl")}
        self.assertIn("Base", classes)
        self.assertIn("Derived", classes)
        self.assertIn("Inner", classes)
        self.assertNotIn("ForwardOnly", classes)
        self.assertIn("Base", classes["Derived"].get("supers", ""))

        structs = {r["name"]: r for r in _ops(rows, "struct_decl")}
        self.assertIn("Point", structs)

        methods = {r["name"]: r for r in _ops(rows, "method_decl")}
        self.assertIn(LIAN_INTERNAL.CLASS_INIT, methods)
        self.assertIn(LIAN_INTERNAL.CLASS_STATIC_INIT, methods)
        self.assertIn("Derived", methods)
        self.assertIn("~Derived", methods)
        self.assertIn("get", methods)

        # Pure virtual declaration must not become a variable_decl field.
        field_names = {r["name"] for r in _ops(rows, "variable_decl")}
        self.assertIn("secret", field_names)
        self.assertIn("value", field_names)
        self.assertNotIn("pure", field_names)

        # Base ctor call and member initializer field_write emitted in Derived constructor.
        self.assertTrue(any(c.get("name") == "Base" for c in _ops(rows, "call_stmt")))
        self.assertTrue(
            any(
                fw.get("receiver_object") == LIAN_INTERNAL.THIS and fw.get("field") == "value"
                for fw in _ops(rows, "field_write")
            )
        )
        # this->value uses %this.
        self.assertTrue(
            any(
                fr.get("receiver_object") == LIAN_INTERNAL.THIS and fr.get("field") == "value"
                for fr in _ops(rows, "field_read")
            )
        )

    def test_out_of_line_methods_trailing_return_operators_and_clauses(self):
        code = """
class Foo {
public:
    Foo() = default;
    Foo(const Foo&) = delete;
    operator bool() const { return true; }
    int operator+(const Foo& o) const { return 1; }
};
auto Foo::bar(int x) -> int { return x; }
Foo::Foo(int v) : Base(v), m(v) {}
Foo::~Foo() {}
Foo::operator int() { return 0; }
int ProfileModel::importProfilesFromZip() { return 0; }
template <typename T>
void Bar<T>::run(T& x) { x.go(); }
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-out-of-line")

        methods = {r["name"]: r for r in _ops(rows, "method_decl")}
        self.assertIn("ProfileModel::importProfilesFromZip", methods)
        self.assertIn("Foo::bar", methods)
        self.assertEqual(methods["Foo::bar"].get("data_type"), "int")
        self.assertIn("Foo::Foo", methods)
        self.assertIn("Foo::~Foo", methods)
        self.assertIn("Bar::run", methods)
        self.assertIn("operator bool", methods)
        self.assertIn("operator+", methods)
        self.assertIn("Foo::operator int", methods)

        all_methods = _ops(rows, "method_decl")
        self.assertTrue(any("default" in str(m.get("attrs", "")) for m in all_methods if m["name"] == "Foo"))
        self.assertTrue(any("delete" in str(m.get("attrs", "")) for m in all_methods if m["name"] == "Foo"))
        self.assertIn("typename T", str(methods["Bar::run"].get("type_parameters", "")))


class TestCppParserNamespacesTemplatesAndImports(unittest.TestCase):
    def test_namespaces_using_aliases_enum_and_extern_c(self):
        code = """
namespace a::b {
    using namespace std;
    using std::string;
    using MyVec = std::vector<int>;
    namespace fs = std::filesystem;
    enum class Color : uint8_t { Red = 1, Green = 2 };
}
namespace {
    int hidden = 1;
}
extern "C" {
    void c_api(int x) {}
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-ns")

        ns_names = [r["name"] for r in _ops(rows, "namespace_decl")]
        self.assertEqual(ns_names, ["a", "b"])

        from_imports = _ops(rows, "from_import_stmt")
        self.assertTrue(any(r.get("source") == "std" and r.get("name") == "*" for r in from_imports))
        self.assertTrue(any(r.get("source") == "std" and r.get("name") == "string" for r in from_imports))

        imports = _ops(rows, "import_stmt")
        self.assertTrue(any(r.get("name") == "std.filesystem" and r.get("alias") == "fs" for r in imports))

        aliases = _ops(rows, "type_alias_decl")
        self.assertTrue(any(r.get("name") == "MyVec" for r in aliases))

        enums = _ops(rows, "enum_decl")
        self.assertEqual(len(enums), 1)
        self.assertEqual(enums[0]["name"], "Color")
        self.assertIn("scoped", str(enums[0].get("attrs", "")))
        self.assertIn("uint8_t", str(enums[0].get("attrs", "")))

        self.assertIn("hidden", {r["name"] for r in _ops(rows, "variable_decl")})
        self.assertIn("c_api", {r["name"] for r in _ops(rows, "method_decl")})

    def test_template_decls_and_template_calls(self):
        code = """
template <typename T, int N = 4>
class Box {
    T val;
public:
    template <typename V>
    V convert(T x) { return V(x); }
};
void run() {
    auto r1 = make<Foo>(4);
    auto r2 = obj.template get<int>(3);
    auto r3 = std::make_shared<Foo>(1);
    auto r4 = Foo<int>::bar(2);
    auto r5 = a::b::c(5);
    auto r6 = ::global_fn(6);
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-templates")

        classes = {r["name"]: r for r in _ops(rows, "class_decl")}
        self.assertIn("Box", classes)
        self.assertIn("typename T", str(classes["Box"].get("type_parameters", "")))

        calls = _ops(rows, "call_stmt")
        self.assertTrue(any(c.get("name") == "make" for c in calls))
        self.assertTrue(any(c.get("name") == "global_fn" for c in calls))

        ocalls = _ops(rows, "object_call_stmt")
        self.assertTrue(any(c.get("receiver") == "obj" and c.get("name") == "get" for c in ocalls))
        self.assertTrue(any(c.get("receiver") == "std" and c.get("name") == "make_shared" for c in ocalls))
        self.assertTrue(any(c.get("receiver") == "Foo" and c.get("name") == "bar" for c in ocalls))
        self.assertTrue(any(c.get("name") == "c" for c in ocalls))


class TestCppParserMemoryCastsAndSubscript(unittest.TestCase):
    def test_new_delete_stack_object_and_nullptr(self):
        code = """
void mem(int n, void* buf) {
    auto p = new Foo(1, 2);
    auto q = new (buf) Foo{3};
    auto a = new int[n];
    auto b = new int[3]{1, 2, 3};
    delete p;
    delete[] a;
    Foo f(1, 2);
    int x(5);
    void* z = nullptr;
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-mem")

        new_objs = _ops(rows, "new_object")
        self.assertGreaterEqual(len(new_objs), 3)
        self.assertTrue(all(no.get("data_type") == "Foo" for no in new_objs))

        new_arrs = _ops(rows, "new_array")
        self.assertEqual(len(new_arrs), 2)
        self.assertTrue(any(na.get("length") == "n" for na in new_arrs))
        self.assertTrue(any(na.get("length") == "3" for na in new_arrs))

        dels = _ops(rows, "del_stmt")
        self.assertEqual({d.get("name") for d in dels}, {"p", "a"})

        assigns = _ops(rows, "assign_stmt")
        self.assertTrue(any(a.get("target") == "z" and a.get("operand") == LIAN_INTERNAL.NULL for a in assigns))
        self.assertTrue(any(a.get("target") == "x" and a.get("operand") == "5" for a in assigns))

    def test_subscript_indices_preserved(self):
        code = """
void idx(int* a, int* b, int i, int j) {
    a[i] = b[j];
    a[i]++;
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-subscript")

        reads = _ops(rows, "array_read")
        writes = _ops(rows, "array_write")
        self.assertTrue(any(r.get("array") == "b" and r.get("index") == "j" for r in reads))
        self.assertTrue(any(r.get("array") == "a" and r.get("index") == "i" for r in reads))
        self.assertTrue(any(w.get("array") == "a" and w.get("index") == "i" for w in writes))
        self.assertTrue(all(r.get("index") for r in reads))
        self.assertTrue(all(w.get("index") for w in writes))

    def test_cpp_casts(self):
        code = """
void casts(void* p, Base* b, const char* s) {
    int a = static_cast<int>(3.14);
    auto d = dynamic_cast<Derived*>(b);
    auto r = reinterpret_cast<int*>(p);
    auto c = const_cast<char*>(s);
    int f = int(a);
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-casts")

        casts = _ops(rows, "type_cast_stmt")
        self.assertEqual(len(casts), 5)
        types = [c.get("data_type") for c in casts]
        self.assertIn("int", types)
        self.assertIn("Derived*", types)
        self.assertIn("int*", types)
        self.assertIn("char*", types)


class TestCppParserControlFlowAndModern(unittest.TestCase):
    def test_condition_clause_range_for_and_exceptions(self):
        code = """
void ctrl(std::vector<int>& vec, std::map<int, int>& mp) {
    if (int x = get(); x > 0) { use(x); }
    if (int y = get()) { use(y); }
    while (auto p = next()) { use(p); }
    switch (int s = get(); s) { case 1: break; }
    for (const auto& item : vec) { use(item); }
    for (const auto& [k, v] : mp) { use(k, v); }
    for (int init = 0; auto& elem : vec) { use(elem); }
    try {
        throw std::runtime_error("boom");
    } catch (const std::exception& e) {
        log(e.what());
        throw;
    } catch (...) {
        recover();
    }
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-ctrl")

        forins = _ops(rows, "forin_stmt")
        self.assertEqual(len(forins), 3)
        self.assertEqual({f.get("receiver") for f in forins}, {"vec", "mp"})

        var_names = {r["name"] for r in _ops(rows, "variable_decl")}
        for expected in ("x", "y", "p", "s", "k", "v", "init", "e"):
            self.assertIn(expected, var_names)

        self.assertEqual(len(_ops(rows, "try_stmt")), 1)
        catches = _ops(rows, "catch_clause")
        self.assertEqual(len(catches), 2)
        self.assertEqual([c.get("exception") for c in catches], ["e", "..."])
        self.assertEqual(len(_ops(rows, "throw_stmt")), 2)

    def test_lambdas_structured_bindings_qualified_assign_and_coroutines(self):
        code = """
void modern(int a, int b) {
    auto f1 = [a, &b, c = a + 1](int x) mutable -> int { return a + b + c + x; };
    auto f2 = [=](auto x) { return x; };
    auto f3 = [] { return 0; };
    auto [p, q] = make_pair(1, 2);
    Ns::counter = 1;
    Ns::counter += 2;
    static_assert(sizeof(int) == 4, "bad");
    auto s1 = R"delim(hello)delim";
    auto s2 = 100ms;
    auto co1 = co_await async_op();
    co_yield co1;
    co_return co1;
}
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-modern")

        lambdas = [m for m in _ops(rows, "method_decl") if "lambda" in str(m.get("attrs", ""))]
        self.assertEqual(len(lambdas), 3)
        self.assertTrue(any(m.get("data_type") == "int" for m in lambdas))

        var_names = {r["name"] for r in _ops(rows, "variable_decl")}
        self.assertIn("c", var_names)
        self.assertIn("p", var_names)
        self.assertIn("q", var_names)

        self.assertTrue(
            any(fw.get("receiver_object") == "Ns" and fw.get("field") == "counter" for fw in _ops(rows, "field_write"))
        )
        self.assertEqual(len(_ops(rows, "assert_stmt")), 1)
        self.assertEqual(len(_ops(rows, "await_stmt")), 1)
        self.assertEqual(len(_ops(rows, "yield_stmt")), 1)
        self.assertTrue(any(r.get("name") == "co1" for r in _ops(rows, "return_stmt")))

    def test_deep_cpp_chain_under_trampoline(self):
        chain = "x" + ".f" * 4000
        code = f"void deep() {{ auto v = {chain}; }}\n"
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-deep")
        self.assertGreaterEqual(len(_ops(rows, "field_read")), 4000)

    def test_skips_unconditionally_false_preproc_if_blocks(self):
        code = """
#if 0
int main() { return 0; }
#else
int live_fn() { return 1; }
#endif
#if (0)
int dead_elif() { return 0; }
#elif 1
int live_elif() { return 2; }
#endif
"""
        rows = parse_stage1("cpp", code)
        assert_valid_gir_invariants(self, rows, "cpp-if0")
        names = {m["name"] for m in _ops(rows, "method_decl")}
        self.assertNotIn("main", names)
        self.assertNotIn("dead_elif", names)
        self.assertIn("live_fn", names)
        self.assertIn("live_elif", names)


if __name__ == "__main__":
    unittest.main()
