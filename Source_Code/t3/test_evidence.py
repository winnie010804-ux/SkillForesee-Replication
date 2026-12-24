import unittest
from extended import build, Unknown, check
from evidence import partial
from evaluate import extend

def script(prefix='',spec=''):
    return f"""import argparse
{prefix}
p=argparse.ArgumentParser()
p.add_argument('--mode', required=True{spec})
args=p.parse_args()
"""

class Evidence(unittest.TestCase):
    def test_dictionary(self):
        src=script("D={'red':1,'blue':2}",", choices=list(D.keys())")
        for arg,status in [('--mode red','V'),('--mode pink','I'),('','I'),('--mode red --bogus','I')]:
            self.assertEqual(extend(src,'python scripts/a.py '+arg,'')[0],status)
    def test_abstain(self):
        for code in ["D={'x':1}\nD.update(other)",'from styles import D',"D={'a':1}\nE=D","D={**other}"]:
            self.assertEqual(extend(script(code,", choices=list(D.keys())"),'python a.py --mode x','')[0],'U')
    def test_enum(self):
        src=script("from enum import Enum\nclass Color(Enum):\n    RED='red'",", choices=[c.value for c in Color]")
        self.assertEqual(check(build(src),['--mode','red'])[0],'V')
        self.assertEqual(check(build(src),['--mode','blue'])[0],'I')
    def test_template(self):
        for val in ['<arg>','"$val"','${val}']:
            cmd='python a.py --mode '+val
            self.assertEqual(partial(build(script()),cmd),1)
            self.assertEqual(extend(script(),cmd,'')[0],'U')
        for arg in ['--other <arg>','--mode $(cmd)','--mode <arg> | cat','--mode <arg> --bad','--<name> foo']:
            with self.assertRaises(Unknown):partial(build(script()),'python a.py '+arg)
        with self.assertRaises(Unknown):partial(build(script('',', type=int')),'python a.py --mode <arg>')
