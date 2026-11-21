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
