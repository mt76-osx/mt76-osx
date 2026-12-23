# SPDX-License-Identifier: GPL-3.0-or-later
"""Adds one of our drivers to hostap's driver table:

    register-driver.py path/to/drivers.c NAME
"""
import sys

path, name = sys.argv[1:]
with open(path) as f:
    text = f.read()
anchor = "const struct wpa_driver_ops *const wpa_drivers[] =\n{\n"
if text.count(anchor) != 1:
    sys.exit("drivers.c: cannot find the driver table")
declaration = "extern const struct wpa_driver_ops wpa_driver_%s_ops;\n\n" % name
with open(path, "w") as f:
    f.write(text.replace(anchor, declaration + anchor
                         + "\t&wpa_driver_%s_ops,\n" % name))
