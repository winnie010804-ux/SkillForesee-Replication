import hashlib
def git(b):return hashlib.sha1(b'blob %d\0'%len(b)+b).hexdigest()
