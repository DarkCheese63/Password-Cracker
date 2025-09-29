# crack_windows_fixed.py — minimal fixes (Windows 10)
import time
from passlib.hash import sha512_crypt

WORDLIST = "D:/classes/cpre 230/homework 2/100k-most-used-passwords-NIST.txt"
SHADOW   = "D:/classes/cpre 230/homework 2/shadow.txt"

# read the hashed password line
with open(SHADOW, 'r', encoding='utf-8', errors='ignore') as f:
    HashedPass = f.readline().strip()
    

if ':' in HashedPass:
    HashedPass = HashedPass.split(':')[1]

fullHash = HashedPass

# parse by $ parts
parts = fullHash.split('$')
if len(parts) < 4 or parts[1] != '6':
    raise SystemExit("unexpected $6$ format in shadow file")


# remove the rounds from the hashed password
if parts[2].startswith('rounds='):
    rounds = int(parts[2].split('=', 1)[1])
    salt = parts[3]
else:
    rounds = None
    salt = parts[2]






# make the passwrod into a hash and remove the rounds
def make_hash(passw):
    if rounds:
        return sha512_crypt.using(salt=salt, rounds=rounds).hash(passw)
    return sha512_crypt.using(salt=salt).hash(passw)



start = time.time()
with open(WORDLIST, 'r', encoding='utf-8', errors='ignore') as fin:
    # uses enumerate to start the index at 1 instead of 0 to make it more readable
    for i, line in enumerate(fin, 1):
        passw = line.strip()
        if not passw:
            continue
        # runs the hashing function on each password
        h = make_hash(passw)
        if sha512_crypt.verify(passw, fullHash):
            # if the hashed password equals the password we are cracking print the matched password
            print(f"[MATCH] password found: {passw!r} (line {i}) time: {time.time()-start:.1f}s")
            break
        # print the amount of passwords and the amount of time per 5000 passwords checked
        if i % 5000 == 0:
            print(f"checked {i} passwords — elapsed {time.time()-start:.1f}s")
    else:
        print("No match found.")
