"""Static typing checks for posix1e-stubs (verified by mypy, not executed)."""

from pathlib import Path, PurePath
import posix1e

# Constants
_c_err1: int = posix1e.ACL_DUPLICATE_ERROR
_c_err2: int = posix1e.ACL_ENTRY_ERROR
_c_err3: int = posix1e.ACL_MISS_ERROR
_c_err4: int = posix1e.ACL_MULTI_ERROR

_c_perm1: int = posix1e.ACL_READ
_c_perm2: int = posix1e.ACL_WRITE
_c_perm3: int = posix1e.ACL_EXECUTE

_c_type1: int = posix1e.ACL_TYPE_ACCESS
_c_type2: int = posix1e.ACL_TYPE_DEFAULT

_c_tag1: int = posix1e.ACL_UNDEFINED_TAG
_c_tag2: int = posix1e.ACL_USER_OBJ
_c_tag3: int = posix1e.ACL_USER
_c_tag4: int = posix1e.ACL_GROUP_OBJ
_c_tag5: int = posix1e.ACL_GROUP
_c_tag6: int = posix1e.ACL_MASK
_c_tag7: int = posix1e.ACL_OTHER

_c_has1: int = posix1e.HAS_ACL_CHECK
_c_has2: int = posix1e.HAS_ACL_ENTRY
_c_has3: int = posix1e.HAS_ACL_FROM_MODE
_c_has4: int = posix1e.HAS_COPY_EXT
_c_has5: int = posix1e.HAS_EQUIV_MODE
_c_has6: int = posix1e.HAS_EXTENDED_CHECK

_c_txt1: int = posix1e.TEXT_ABBREVIATE
_c_txt2: int = posix1e.TEXT_ALL_EFFECTIVE
_c_txt3: int = posix1e.TEXT_NUMERIC_IDS
_c_txt4: int = posix1e.TEXT_SMART_INDENT
_c_txt5: int = posix1e.TEXT_SOME_EFFECTIVE


# Valid usage across all accepted argument types
def _check_valid(path: Path, pure: PurePath) -> None:
    a0 = posix1e.ACL()
    a1 = posix1e.ACL(file="/tmp/f")
    a2 = posix1e.ACL(file=b"/tmp/f")
    a3 = posix1e.ACL(file=path)
    a4 = posix1e.ACL(file=pure)
    a5 = posix1e.ACL(filedef="/tmp/d")
    a6 = posix1e.ACL(filedef=path)
    a7 = posix1e.ACL(fd=3)
    with open("/tmp/f", "rb") as f:
        a8 = posix1e.ACL(fd=f)
        a1.applyto(f)
        a1.applyto(f, posix1e.ACL_TYPE_ACCESS)
        ext_f: bool = posix1e.has_extended(f)
    a9 = posix1e.ACL(text="u::rw,g::r,o::-")
    a10 = posix1e.ACL(acl=a9)
    a11 = posix1e.ACL(mode=0o644)
    state: bytes = a9.__getstate__()
    a12 = posix1e.ACL(data=state)
    a12.__setstate__(state)

    a1.applyto("/tmp/f")
    a1.applyto(b"/tmp/f", posix1e.ACL_TYPE_ACCESS)
    a1.applyto(path, posix1e.ACL_TYPE_DEFAULT)
    a1.applyto(pure)
    a1.applyto(3)
    a1.applyto(3, posix1e.ACL_TYPE_ACCESS)

    a1.calc_mask()
    chk: bool | tuple[int, int] = a1.check()
    mode: int = a1.equiv_mode()
    is_valid: bool = a1.valid()
    txt1: bytes = a1.to_any_text()
    txt2: bytes = a1.to_any_text(
        prefix="p:",
        separator=b",",
        options=posix1e.TEXT_ABBREVIATE | posix1e.TEXT_NUMERIC_IDS,
    )

    e1: posix1e.Entry = a0.append()
    e2: posix1e.Entry = a0.append(e1)
    e3: posix1e.Entry = posix1e.Entry(a0)
    e3.copy(e1)
    parent: posix1e.ACL = e1.parent
    tag: int = e1.tag_type
    e1.tag_type = posix1e.ACL_USER
    qual: int = e1.qualifier
    e1.qualifier = 1000
    for entry in a0:
        _e: posix1e.Entry = entry
        _ = _e

    p1: posix1e.Permset = e1.permset
    p2: posix1e.Permset = posix1e.Permset(e1)
    e2.permset = p1
    r: bool = p1.read
    w: bool = p1.write
    x: bool = p1.execute
    p1.read = True
    p1.write = False
    p1.execute = True
    p1.clear()
    p1.add(posix1e.ACL_READ)
    p1.delete(posix1e.ACL_WRITE)
    has_x: bool = p1.test(posix1e.ACL_EXECUTE)
    a0.delete_entry(e2)

    posix1e.delete_default("/tmp/d")
    posix1e.delete_default(b"/tmp/d")
    posix1e.delete_default(path)
    posix1e.delete_default(pure)

    ext1: bool = posix1e.has_extended("/tmp/f")
    ext2: bool = posix1e.has_extended(b"/tmp/f")
    ext3: bool = posix1e.has_extended(path)
    ext4: bool = posix1e.has_extended(pure)
    ext5: bool = posix1e.has_extended(3)

    _ = (
        a2, a3, a4, a5, a6, a7, a8, a10, a11, ext_f,
        chk, mode, is_valid, txt1, txt2, parent, tag, qual,
        p2, r, w, x, has_x, ext1, ext2, ext3, ext4, ext5,
    )


# Negative checks (verified with --warn-unused-ignores)
def _check_invalid() -> None:
    acl = posix1e.ACL(text="u::rw,g::r,o::-")
    entry = next(iter(acl))
    permset = entry.permset

    # Positional-only arguments reject keywords
    acl.applyto("/tmp/f", flag=posix1e.ACL_TYPE_ACCESS)  # type: ignore[call-arg]
    posix1e.delete_default(path="/tmp/d")  # type: ignore[call-arg]
    posix1e.has_extended(item="/tmp/f")  # type: ignore[call-arg]
    acl.__setstate__(state=b"")  # type: ignore[call-arg]
    permset.add(perm=posix1e.ACL_READ)  # type: ignore[call-arg]
    permset.delete(perm=posix1e.ACL_READ)  # type: ignore[call-arg]
    permset.test(perm=posix1e.ACL_READ)  # type: ignore[call-arg]

    # to_any_text returns bytes and takes bytes separator
    _bad_txt: str = acl.to_any_text()  # type: ignore[assignment]
    acl.to_any_text(separator=",")  # type: ignore[arg-type]

    # Invalid item/path types
    posix1e.delete_default(3)  # type: ignore[arg-type]
    posix1e.delete_default(object())  # type: ignore[arg-type]
    posix1e.has_extended(object())  # type: ignore[arg-type]
    acl.applyto(object())  # type: ignore[arg-type]

    # Entry.parent is read-only
    entry.parent = acl  # type: ignore[misc]

    # Permset.add is an instance method, not a classmethod
    posix1e.Permset.add(posix1e.ACL_READ)  # type: ignore[call-arg, arg-type]

    # C types cannot be subclassed (@final)
    class _SubACL(posix1e.ACL):  # type: ignore[misc]
        pass

    class _SubEntry(posix1e.Entry):  # type: ignore[misc]
        pass

    class _SubPermset(posix1e.Permset):  # type: ignore[misc]
        pass

    _ = (_bad_txt, _SubACL, _SubEntry, _SubPermset)
