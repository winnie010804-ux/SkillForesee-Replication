"""Read complete table-leaf records within the fixed GitSkills v1.0.0 byte ranges.
Partial rows are never joined across ranges. Every retained body is checked by Git blob ID.
"""
import hashlib,json,struct
from pathlib import Path
from collections import Counter
P=4096
def sha(data):return hashlib.sha256(data).hexdigest()
def git(data):return hashlib.sha1(b'blob %d\0'%len(data)+data).hexdigest()
def var(b,x):
    n=0
    for i in range(9):
        k=b[x];x+=1
        if i==8:return 256*n+k,x
        n=128*n+(k&127)
        if k<128:return n,x
def unpack(data):
    h,x=var(data,0);p=h
    row=[]
    while x<h:
        k,x=var(data,x)
        if k>=12:n=(k-12)//2
        else:n=[0,1,2,3,4,6,8,8,0,0,0,0][k]
        v=data[p:p+n];p+=n
        if k==0:v=None
        elif k<7:v=int.from_bytes(v,'big',signed=True)
        elif k in (8,9):v=k-8
        elif k>=13 and k%2:v=v.decode('utf-8')
        row.append(v)
    assert x==h and p==len(data)
    return row
def rows(data,offset,counts):
    for pos in range(0,len(data)-P+1,P):
        if data[pos]!=13:continue
        b=data[pos:pos+P]
        n=int.from_bytes(b[3:5],'big')
        if not 0<n<=P//4 or b[7]>60:continue
        for i in range(n):
            ptr=int.from_bytes(b[8+2*i:10+2*i],'big')
            if not 8+2*n<=ptr<P:continue
            try:
                size,x=var(b,ptr);rid,x=var(b,x)
                if not 40<=size<10_000_000:continue
                local=size
                if size>P-35:
                    local=489+(size-489)%(P-4)
                    if local>P-35:local=489
                if x+local>P:continue
                buf=bytearray(b[x:x+local]);q=b[x+local:x+local+4]
                while len(buf)<size:
                    j=(int.from_bytes(q,'big')-1)*P-offset
                    if not 0<=j<=len(data)-P:break
                    q=data[j:j+4];buf.extend(data[j+4:j+4+min(size-len(buf),P-4)])
                if len(buf)!=size:counts['partial']+=1;continue
                a=unpack(buf)
                if len(a)!=30 or not isinstance(a[4],str) or len(a[4])!=40:continue
                counts['artifact']+=1
                if a[14]!=1 or a[2]!='SKILL.md' or not a[6]:continue
                if git(a[6].encode())!=a[4]:counts['bad_blob']+=1;continue
                counts['intact']+=1
                yield rid,a[0],a[1],a[4],a[6]
            except (ValueError,IndexError,AssertionError,UnicodeError,AttributeError):
                continue
if __name__=='__main__':
    for i,(a,b) in enumerate(json.load(open('plan.json'))['blocks']):
        p=Path('block'+str(i))
        if not p.exists():continue
        c=Counter();d=p.read_bytes();allrows=list(rows(d,a,c))
        print(i,len(d),c,len(set(r[1] for r in allrows)))
