"""
pytest compatibility shim for systems where pytest is not yet installed in the environment.
Provides raises, fixture, and mark decorators.
"""

class _RaisesContext:
    def __init__(self, exc_type):
        self.exc_type = exc_type

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            raise AssertionError(f"Expected exception {self.exc_type.__name__} was not raised")
        return issubclass(exc_type, self.exc_type)


def raises(exc_type):
    return _RaisesContext(exc_type)


def fixture(*args, **kwargs):
    def decorator(fn):
        return fn
    if len(args) == 1 and callable(args[0]):
        return args[0]
    return decorator


class _PytestMark:
    def parametrize(self, *args, **kwargs):
        def decorator(fn):
            return fn
        return decorator

    def skip(self, *args, **kwargs):
        def decorator(fn):
            return fn
        return decorator


mark = _PytestMark()

def _real_pytest():
    import os

    # This file is at the repository root, so `python -m pytest` would run it
    # instead of the installed pytest. Drop the repository root from sys.path,
    # import the real package, restore sys.path and hand over to it.
    root = os.path.dirname(os.path.abspath(__file__))
    saved = list(sys.path)
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != root]
    try:
        import pytest as _installed
    finally:
        sys.path[:] = saved
    return _installed


if __name__ == "__main__":
    import sys

    raise SystemExit(_real_pytest().main(sys.argv[1:]))
