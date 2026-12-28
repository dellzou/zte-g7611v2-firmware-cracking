# -*- coding: utf-8 -*-
"""Readable JVM bytecode disassembler built on jawa.

Install: pip install jawa
Usage:   python jdis.py <jar-or-dir> <internal/Class/Name> [outfile]
"""
import sys, os, zipfile, io, struct
try:
    from jawa.cf import ClassFile
except ImportError:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pylib_jawa'))
    from jawa.cf import ClassFile


def load_class(src, name):
    if os.path.isdir(src):
        p = os.path.join(src, name + '.class')
        with open(p, 'rb') as f:
            return ClassFile(f)
    z = zipfile.ZipFile(src)
    data = z.read(name + '.class')
    return ClassFile(io.BytesIO(data))


def u8(cf, idx):
    try:
        c = cf.constants.get(idx)
    except Exception:
        return '?#%s' % idx
    t = type(c).__name__
    try:
        if t == 'String':
            return repr(c.string.value)
        if t in ('Integer', 'Float', 'Long', 'Double'):
            return repr(c.value)
        if t == 'ConstantClass':
            return 'class ' + c.name.value
        if t in ('MethodReference', 'InterfaceMethodRef'):
            nt = c.name_and_type
            return '%s.%s%s' % (c.class_.name.value, nt.name.value, nt.descriptor.value)
        if t == 'FieldReference':
            nt = c.name_and_type
            return '%s.%s:%s' % (c.class_.name.value, nt.name.value, nt.descriptor.value)
        if t == 'NameAndType':
            return '%s%s' % (c.name.value, c.descriptor.value)
        return '%s %r' % (t, getattr(c, 'value', None))
    except Exception as e:
        return '?%s(%s)' % (idx, e)


def main():
    src, name = sys.argv[1], sys.argv[2]
    out = sys.argv[3] if len(sys.argv) > 3 else None
    cf = load_class(src, name)
    lines = []
    lines.append('CLASS %s  super=%s' % (cf.this.name.value, cf.super_.name.value if cf.super_ else ''))
    for m in cf.methods:
        lines.append('')
        lines.append('==== %s %s' % (m.name.value, m.descriptor.value))
        if not m.code:
            lines.append('  (abstract/native)')
            continue
        try:
            code = m.code.disassemble()
        except Exception as e:
            lines.append('  <disassemble error %s>' % e)
            continue
        for ins in code:
            mn = ins.mnemonic
            ops = []
            for o in ins.operands:
                if not hasattr(o, 'value'):
                    ops.append(repr(o))
                    continue
                v = o.value
                if o.op_type.name in ('CONSTANT_INDEX',):
                    ops.append(u8(cf, v))
                elif o.op_type.name == 'BRANCH':
                    # jawa stores a signed relative offset
                    ops.append('->%d' % (ins.pos + v))
                elif o.op_type.name == 'LOCAL_INDEX':
                    ops.append('local%d' % v)
                else:
                    ops.append(str(v))
            lines.append('  %4d: %-14s %s' % (ins.pos, mn, ' '.join(ops)))
        if getattr(m.code, 'exception_table', None):
            for ex in m.code.exception_table:
                lines.append('  EXC start=%s end=%s handler=%s type=%s' % (
                    getattr(ex, 'start_pc', '?'), getattr(ex, 'end_pc', '?'),
                    getattr(ex, 'handler_pc', '?'), getattr(ex, 'catch_type', '?')))
    text = '\n'.join(lines)
    if out:
        open(out, 'w', encoding='utf-8').write(text)
        print('wrote', out, len(lines), 'lines')
    else:
        print(text)


if __name__ == '__main__':
    main()
