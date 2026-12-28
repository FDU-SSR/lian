"""Dynamic dispatch example: function parameters and dict-based dispatch."""


def add(a, b):
    return a + b


def sub(a, b):
    return a - b


def mul(a, b):
    return a * b


def apply(operation, a, b):
    return operation(a, b)


def compute(op, a, b):
    funcs = {"add": add, "sub": sub}
    fn = funcs.get(op, mul)
    return fn(a, b)


def main():
    apply(sub, 3, 4)
    compute("add", 1, 2)


if __name__ == "__main__":
    main()
