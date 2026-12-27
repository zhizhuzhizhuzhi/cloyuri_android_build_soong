#!/usr/bin/env python
"""Check boot jars.

Usage: check_boot_jars.py <dexdump_path> <package_allow_list_file>
       [--device-packages <file>] <jar1> <jar2> ...
"""
import logging
import os
import re
import subprocess
import sys
import xml.etree.ElementTree

# The compiled allow list RE.
allow_list_re = None


def LoadAllowList(filename):
    """ Load and compile allow list regular expressions from filename."""
    lines = []
    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            lines.append(line)
    combined_re = r'^(%s)$' % '|'.join(lines)
    global allow_list_re #pylint: disable=global-statement
    try:
        allow_list_re = re.compile(combined_re)
    except re.error:
        logging.exception(
            'Cannot compile package allow list regular expression: %r',
            combined_re)
        allow_list_re = None
        return False
    return True

def LoadDevicePackages(filename, jars):
    """Read exact (JAR basename, package) pairs. Never apply a device regex globally."""
    names = [os.path.basename(path) for path in jars]
    packages = {}
    with open(filename, encoding='utf-8') as source:
        for line_no, line in enumerate(source, 1):
            line = line.partition('#')[0].strip()
            if not line:
                continue
            fields = line.split()
            if (len(fields) != 2 or not re.fullmatch(r'[\w.+-]+\.jar', fields[0])
                    or names.count(fields[0]) != 1
                    or not re.fullmatch(r'[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+', fields[1])
                    or fields[1] in packages.get(fields[0], ())):
                raise ValueError(f'{filename}:{line_no}: invalid or ambiguous JAR package')
            packages.setdefault(fields[0], set()).add(fields[1])
    return packages


def CheckDexJar(dexdump_path, allow_list_path, jar, additional_packages=()):
    """Check a dex jar file."""
    # Use dexdump to generate the XML representation of the dex jar file.
    p = subprocess.run([dexdump_path, '-l', 'xml', jar], stdout=subprocess.PIPE)
    stdout = p.stdout
    if p.returncode != 0:
        return False

    packages = 0
    try:
        # TODO(b/172063475) - improve performance
        root = xml.etree.ElementTree.fromstring(stdout)
    except xml.etree.ElementTree.ParseError as e:
        print('Error processing jar %s - %s' % (jar, e), file=sys.stderr)
        print(stdout, file=sys.stderr)
        return False
    for package_elt in root.iterfind('package'):
        packages += 1
        package_name = package_elt.get('name')
        if not package_name or not (allow_list_re.fullmatch(package_name)
                                     or package_name in additional_packages):
            # Report the name of a class in the package as it is easier to
            # navigate to the source of a concrete class than to a package
            # which is often required to investigate this failure.
            class_name = package_elt[0].get('name')
            if package_name:
                class_name = package_name + '.' + class_name
            print((
                'Error: %s contains class file %s, whose package name "%s" is '
                'empty or not in the allow list %s of packages allowed on the '
                'bootclasspath.'
                % (jar, class_name, package_name, allow_list_path)),
                  file=sys.stderr)
            return False
    if packages == 0:
        print(('Error: %s does not contain any packages.' % jar),
              file=sys.stderr)
        return False
    return True

def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    dexdump_path = argv[0]
    allow_list_path = argv[1]

    if not LoadAllowList(allow_list_path):
        return 1

    jars = argv[2:]
    extra = {}
    if jars[0] == '--device-packages':
        if len(jars) < 3:
            print(__doc__, file=sys.stderr)
            return 1
        try:
            extra = LoadDevicePackages(jars[1], jars[2:])
        except (ValueError, OSError) as error:
            print(error, file=sys.stderr)
            return 1
        jars = jars[2:]

    passed = True
    for jar in jars:
        if not CheckDexJar(dexdump_path, allow_list_path, jar,
                           extra.get(os.path.basename(jar), ())):
            passed = False
    if not passed:
        return 1

    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
