#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Format 5.3.0 at toy sizes (ANALYSIS.md, sections 5.10 and 5.11). It is the model of section 5.10 with
# small numbers in the place of 512 and 128: a keyed random function R with keys of k bits in the place
# of HMAC-SHA-512, an ideal cipher E on words of w bits with keys of a bits in the place of AES-128, a
# block of two words, three layers with the quarter shuffle of two words between them, and salts of s
# bits. A key file makes a file as section 2 says: the keys of the salt from R under its key at the
# messages of the salt (an AES key for every layer, the mask key, the MAC key and the mask of the
# padding), the whitening and a tweak for every block from R under the mask key, CBC with the tweak on
# both sides of the core, and the tag from R under the MAC key over the body, which holds the salt and the
# IV. Files of format 5.2.0 are submitted too: their MAC key is R under the key of the key file at a label
# without a salt. A file submitted is checked under the key of the key file it is submitted to, and one
# that passes ends the run, as in the games of section 5.9. The randomness of a run is drawn value by
# value from a seed, so that two worlds of the derivation can run on the same randomness and be compared
# answer by answer. Salts and IVs are drawn among their values that are not zero, and the counts here
# have 2^s - 1 salts: the program ends a run that draws a zero one in error 14, in every world alike, and
# the analysis counts a draw as a uniform one.
#
# The attacker of parts 1 to 3 makes files with every key file; submits files of other key files,
# altered files, files with fresh salts, files of format 5.2.0 and files built from keys that it derived
# from a guess; and evaluates R at the messages of the keys, at bodies, at the messages of the whitening
# and the tweak and under values that it got, and E in both directions. There are three salts, so files
# share salts within a key file and between key files, and key files make the salts of foreign files
# submitted to them before.
#
#   1. Steps 1 to 3 of section 5.11. World 0 with the checks of the files submitted made at the end of the
#      run runs alike with world 0 until a file passes its check. With R programmed at the points of the
#      instances (a key file and a salt that it makes) to rho_j and mu_(j,s) from the first file of the
#      instance, it runs alike with world 3 unless one of the events of the derivation happens: the
#      attacker evaluates R under the key of a key file at a message of a salt that the key file makes, or
#      under the MAC key of an instance at a body with its salt; two key files have one key; two key files
#      that make one salt have one MAC key for it. The frequency of each event in world 3 is set beside
#      the count of the derivation for it.
#   2. Step 4 of sections 5.10 and 5.11. World 3 with E drawn value by value runs alike with world 4 unless
#      two words of the first layer of a file, or of two files of one instance, are equal at the input or
#      at the output, the key of a first layer is another AES key of the files, or an evaluation of E by
#      the attacker meets a first layer. The attacker of this part also takes keys, inputs and outputs of
#      the first layers from the run, so that its evaluations meet them often; the frequencies of its
#      events say nothing about the counts.
#   3. The checks find a wrong derivation: a world 3 with one function for every salt, that of the first
#      key file that makes it, which is right only where one key file makes the salt, and step 4 without
#      the event of two files of one instance, differ from the worlds before them in runs without an event
#      of their lists.
#   4. Attacks in the real and the ideal world, set beside the terms of the bound at these sizes: a key
#      search at the salt that the most key files make, which stays below q_h/2^k where the bound has
#      nu q_h/2^k; and a file submitted to a key file that does not make its salt, or of format 5.2.0,
#      built against the attacker's evaluations, whose exact probability of acceptance stays below
#      (c + w + 2 + 2m')/2^k.
#   5. The count of an evaluation of E that meets a first layer (section 5.10, step 4), in world 4. An
#      attacker that is told the input of a word of the first layer meets it at the rate of a guess of the
#      AES key, q_e/2^a: the count that the bound does not use. An attacker that is not told it and makes
#      no evaluation of R reaches the count with secret tweaks, 2 (2 sigma) q_e/(2^w 2^a) for two words. An
#      attacker that also guesses mask keys has evaluated R under the mask key and E under the key of the
#      first layer of one salt as often as the count q q_mask q_e/2^(k+a) says, and meets a first layer of
#      such a salt far less often: it needs the two right guesses in one evaluation.
#
# Parts 1 and 2 show that the lists of events are complete at these sizes; what the events cost is the
# count of the derivation, which part 1 sets beside their frequencies for this attacker. Part 4 shows
# what two attacks reach, not that no attack reaches more, and part 5 the same for the three attackers
# of the count. The script needs Python 3 and nothing else, takes no argument and about 20 seconds, and
# exits with 1 if a check fails. The runs have fixed seeds.
#
#   tools/toy_format.py

import hashlib
import math
import random
import sys
from collections import Counter, defaultdict
from math import factorial

failed = False
LAYERS = 3  # the layers of the toy core
SALTED = ("aes", "mask", "mac", "pad")  # the messages of a salt under K: 34 or 35 bytes in the format
L520 = ("520",)  # the label of the MAC key of format 5.2.0 under K, without a salt: 18 bytes


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def H(*parts):
    """A uniform 64-bit value for every list of arguments: the randomness of a run, value by value."""
    return int.from_bytes(hashlib.blake2b(repr(parts).encode(), digest_size=8).digest(), "big")


def nu(q, u, n):
    """The factor of section 5.11 for q files, u key files and n salts."""
    return sum(min(1.0, q**t / (factorial(t) * n ** (t - 1))) for t in range(1, u + 1))


def salt_messages(s):
    """The messages under K of the salt s: the AES key of every layer, the mask key, the MAC key and the
    mask of the padding."""
    return [("aes", s, l) for l in range(LAYERS)] + [("mask", s), ("mac", s), ("pad", s)]


def name(msg):
    """A message of a salt without the salt."""
    return (msg[0],) + msg[2:]


class World:
    """One run of the format. The kind says which world:
         real    world 0: R and E, and unseal answers at once; a file that passes ends the run
         defer   world 0 with the check of every file submitted made at the end of the run
         prog    defer, with R programmed from the first file of an instance (j, s): rho_j at the messages
                 of s under K_j, mu_(j,s) at the bodies of this format with s under the MAC key of the
                 instance
         w3      world 3 of section 5.11: rho_j and mu_(j,s) for the format, R for the attacker
         w3salt  world 3 with one function for every salt, that of the first key file that makes it
         w3lazy  world 3 with E drawn value by value, coupled with world 4
         w4      world 4, the ideal world: the first layer gives fresh words, which do not enter E, the rest
                 of the core runs through E, and the tags are uniform
    Sizes: keys of R and tags of k bits, AES keys of a bits, words of w bits, salts of s bits, u key files.
    A value of R has 64 bits, and every use takes the bits that it needs."""

    def __init__(self, kind, seed, k, a, w, s, u):
        self.kind, self.seed, self.u = kind, seed, u
        self.w = w
        self.vk, self.va, self.vw, self.vs, self.vb = 1 << k, 1 << a, 1 << w, 1 << s, 1 << (2 * w)
        self.K = [H(seed, "K", j) % self.vk for j in range(u)]
        self.made = []  # (i, j, s, body, tag, AES keys, [(input, output) of every word of the first layer])
        self.makers = defaultdict(list)  # salt -> the key files that make it, in the order of their first file
        self.submitted = []  # (j, body, tag)
        self.trace = []  # what the attacker sees
        self.a_R, self.a_E = [], []  # the attacker's evaluations
        self.prog_key, self.prog_mac = {}, {}  # world prog: the programmed points
        self.ebase, self.perm, self.mu_lazy = {}, {}, {}
        self.stopped = False

    # The randomness: R, rho_j, mu_(j,s) and E as functions of the seed.
    def Rb(self, key, msg):
        return H(self.seed, "R", key, msg)

    def rho(self, j, msg):
        return H(self.seed, "rho", j, msg)

    def mu(self, j, s, body):
        return H(self.seed, "mu", j, s, body) % self.vk

    def mus(self, s, body):
        """World w3salt: one function for every salt, that of the first key file that makes it."""
        return self.mu(self.makers[s][0], s, body)

    def Rp(self, key, msg):
        """R of world prog."""
        if msg[0] in SALTED:
            v = self.prog_key.get((key, msg))
            if v is not None:
                return v
        elif msg[0] == "body" and msg[1] == "530":
            j = self.prog_mac.get((key, msg[2]))
            if j is not None:
                return self.mu(j, msg[2], msg)
        return self.Rb(key, msg)

    def Eb(self, key):
        t = self.ebase.get(key)
        if t is None:
            fwd = list(range(self.vw))
            random.Random(H(self.seed, "E", key)).shuffle(fwd)
            bwd = [0] * self.vw
            for y, z in enumerate(fwd):
                bwd[z] = y
            t = self.ebase[key] = (fwd, bwd)
        return t

    def lazy(self, key):
        t = self.perm.get(key)
        if t is None:
            t = self.perm[key] = ({}, {})
        return t

    def E(self, key, forward, x):
        """E for the layers after the first and for the attacker: in worlds w3lazy and w4 drawn value by
        value, at an input or an output that it has not had a value that it has not taken."""
        if self.kind not in ("w3lazy", "w4"):
            return self.Eb(key)[0 if forward else 1][x]
        fwd, bwd = self.lazy(key)
        table, back = (fwd, bwd) if forward else (bwd, fwd)
        if x not in table:
            v, attempt = H(self.seed, "Ed", key, forward, x) % self.vw, 0
            while v in back:
                attempt += 1
                v = H(self.seed, "Ed", key, forward, x, attempt) % self.vw
            table[x], back[v] = v, x
        return table[x]

    def first_lazy(self, key, x, i, l, wd):
        """E at word wd of the first layer of block l of file i in world w3lazy: the word of world 4 unless
        the input has a value already or that word is taken."""
        fwd, bwd = self.lazy(key)
        if x in fwd:
            return fwd[x]
        o, attempt = H(self.seed, "o", i, l, wd) % self.vw, 0
        while o in bwd:
            attempt += 1
            o = H(self.seed, "o", i, l, wd, attempt) % self.vw
        fwd[x], bwd[o] = o, x
        return o

    # The block: two words, the first in the high bits.
    def words(self, block):
        return block >> self.w, block & (self.vw - 1)

    def join(self, w0, w1):
        return (w0 << self.w) | w1

    def shuffle(self, block):
        """The quarter shuffle on two words: the low half of each word stays, the high halves swap."""
        lo = (1 << (self.w // 2)) - 1
        hi = (self.vw - 1) ^ lo
        w0, w1 = self.words(block)
        return self.join((w0 & lo) | (w1 & hi), (w1 & lo) | (w0 & hi))

    def rest(self, aes, white, o):
        """The core after its first layer: the shuffle, the layers 1 .. L-1 and the last whitening."""
        state = o
        for l in range(1, LAYERS):
            w0, w1 = self.words(self.shuffle(state) ^ white[l])
            state = self.join(self.E(aes[l], True, w0), self.E(aes[l], True, w1))
        return state ^ white[LAYERS]

    # The format.
    def keys_of(self, j, s):
        """The AES keys, the mask key, the MAC key and the mask of the padding of key file j and salt s."""
        if self.kind in ("real", "defer"):
            v = [self.Rb(self.K[j], m) for m in salt_messages(s)]
        elif self.kind == "prog":
            v = [self.Rp(self.K[j], m) for m in salt_messages(s)]
        else:
            v = [self.rho(j, m) for m in salt_messages(s)]
        return [x % self.va for x in v[:LAYERS]], v[LAYERS] % self.vk, v[LAYERS + 1] % self.vk, v[LAYERS + 2] % self.vw

    def seal(self, j, message):
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        iv = 1 + H(self.seed, "iv", i) % (self.vb - 1)
        if j not in self.makers[s]:
            self.makers[s].append(j)
            if self.kind == "prog":  # program the points of the instance, unless another key file did
                for m in salt_messages(s):
                    self.prog_key.setdefault((self.K[j], m), self.rho(j, m))
                self.prog_mac.setdefault((self.Rp(self.K[j], ("mac", s)) % self.vk, s), j)
        aes, mask, mac, pad = self.keys_of(j, s)
        # R under a mask key is R in every world
        white = [self.Rb(mask, ("white", l)) % self.vb for l in range(LAYERS + 1)]
        message = list(message)
        message[-1] ^= pad  # the mask of the length byte, in the low word of the last block
        blocks, io, prev = [], [], iv
        for l, m in enumerate(message):
            T = self.Rb(mask, ("tweak", l)) % self.vb
            outs = []
            for wd, x in enumerate(self.words(m ^ prev ^ T ^ white[0])):
                if self.kind == "w4":
                    o = H(self.seed, "o", i, l, wd) % self.vw
                elif self.kind == "w3lazy":
                    o = self.first_lazy(aes[0], x, i, l, wd)
                else:
                    o = self.Eb(aes[0])[0][x]
                outs.append(o)
                io.append((x, o))
            prev = self.rest(aes, white, self.join(*outs)) ^ T
            blocks.append(prev)
        body = ("body", "530", s, iv, tuple(blocks))
        if self.kind in ("real", "defer"):
            tag = self.Rb(mac, body) % self.vk
        elif self.kind == "prog":
            tag = self.Rp(mac, body) % self.vk
        elif self.kind == "w3":
            tag = self.mu(j, s, body)
        elif self.kind == "w3salt":
            tag = self.mus(s, body)
        elif self.kind == "w3lazy":
            tag = self.mu_lazy.setdefault((j, s, body), H(self.seed, "tag", i) % self.vk)
        else:
            tag = H(self.seed, "tag", i) % self.vk
        self.made.append((i, j, s, body, tag, aes, io))
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def mac_message(self, body):
        """The message under K that gives the MAC key of a body: mac with its salt, or the label of 5.2.0."""
        return ("mac", body[2]) if body[1] == "530" else L520

    def check_now(self, j, body, tag):
        R = self.Rp if self.kind == "prog" else self.Rb
        return R(R(self.K[j], self.mac_message(body)) % self.vk, body) % self.vk == tag

    def unseal(self, j, body, tag):
        self.submitted.append((j, body, tag))
        answer = "error"
        if self.kind == "real" and self.check_now(j, body, tag):
            answer, self.stopped = "accepted", True  # the games answer 1 as soon as a file is accepted
        self.trace.append(("unseal", j, body, tag, answer))
        return answer

    def mu3(self, j, s, body):
        if self.kind == "w3salt":
            return self.mus(s, body)
        if self.kind == "w3lazy" and (j, s, body) in self.mu_lazy:
            return self.mu_lazy[(j, s, body)]
        return self.mu(j, s, body)

    def checks(self):
        """The check of every file submitted, made at the end of the run."""
        out = []
        for j, body, tag in self.submitted:
            s = body[2]
            if self.kind in ("real", "defer", "prog"):
                out.append(self.check_now(j, body, tag))
            elif self.kind == "w4":
                out.append(False)
            elif body[1] == "520":  # world 3: format 5.2.0 as unseal checks it
                out.append(self.Rb(self.Rb(self.K[j], L520) % self.vk, body) % self.vk == tag)
            elif j in self.makers[s]:  # world 3: the instance makes the salt, before or after
                out.append(self.mu3(j, s, body) == tag)
            else:  # with R, where the MAC key of another key file that makes s stands for its function
                v = self.Rb(self.K[j], ("mac", s)) % self.vk
                owner = next((jj for jj in self.makers[s] if self.rho(jj, ("mac", s)) % self.vk == v), None)
                out.append((self.mu3(owner, s, body) if owner is not None else self.Rb(v, body) % self.vk) == tag)
        return out

    # The attacker's evaluations.
    def eval_R(self, key, msg):
        v = self.Rp(key, msg) if self.kind == "prog" else self.Rb(key, msg)
        self.a_R.append((key, msg, v))
        self.trace.append(("R", key, msg, v))
        return v

    def eval_E(self, key, forward, x):
        v = self.E(key, forward, x)
        self.a_E.append((key, forward, x, v))
        self.trace.append(("E", key, forward, x, v))
        return v


def core(w, aes, white, x, forward):
    """The core of the attacker, with every value of E evaluated: G at x, or its inverse."""
    if forward:
        state = x
        for l in range(LAYERS):
            w0, w1 = w.words((w.shuffle(state) if l else state) ^ white[l])
            state = w.join(w.eval_E(aes[l], True, w0), w.eval_E(aes[l], True, w1))
        return state ^ white[LAYERS]
    state = x ^ white[LAYERS]
    for l in range(LAYERS - 1, -1, -1):
        w0, w1 = w.words(state)
        state = w.join(w.eval_E(aes[l], False, w0), w.eval_E(aes[l], False, w1)) ^ white[l]
        state = w.shuffle(state) if l else state
    return state


def build(w, rng, d, s):
    """A file of this format with the salt s, made by the attacker with the keys d that it derived from a
    guess, every value of R and E evaluated."""
    aes = [d[("aes", l)] % w.va for l in range(LAYERS)]
    mask, mac, pad = d[("mask",)] % w.vk, d[("mac",)] % w.vk, d[("pad",)] % w.vw
    white = [w.eval_R(mask, ("white", l)) % w.vb for l in range(LAYERS + 1)]
    iv = 1 + rng.randrange(w.vb - 1)
    message = [rng.randrange(w.vb) for _ in range(rng.randint(1, 2))]
    message[-1] ^= pad
    prev, blocks = iv, []
    for l, m in enumerate(message):
        T = w.eval_R(mask, ("tweak", l)) % w.vb
        prev = core(w, aes, white, m ^ prev ^ T, True) ^ T
        blocks.append(prev)
    body = ("body", "530", s, iv, tuple(blocks))
    return body, w.eval_R(mac, body) % w.vk


def attack(w, seed, steps, peek=False):
    """The attacker of parts 1 to 3: its choices depend on its seed and on what it has seen, and with peek
    also on the keys and the words of the first layers of the files made."""
    rng = random.Random(H(seed, "attacker"))
    files, got, derived, derived520 = [], [], {}, {}
    for _ in range(steps):
        if w.stopped:
            break
        r = rng.random()
        if r < 0.28 or not files:
            j = rng.randrange(w.u)
            body, tag = w.seal(j, [rng.randrange(w.vb) for _ in range(rng.randint(1, 3))])
            files.append((j, body, tag))
        elif r < 0.48:
            way = rng.randrange(5)
            j0, body, tag = files[rng.randrange(len(files))]
            j = rng.randrange(w.u)
            if way == 0 and w.u > 1:  # a file of another key file
                j = rng.choice([x for x in range(w.u) if x != j0])
            elif way == 1:  # an altered file to the key file that made it
                j, tag = j0, tag ^ 1
            elif way == 2:  # a fresh body of this format with any salt
                body = ("body", "530", 1 + rng.randrange(w.vs - 1), 1 + rng.randrange(w.vb - 1),
                        tuple(rng.randrange(w.vb) for _ in range(rng.randint(1, 2))))
                tag = rng.randrange(w.vk)
            elif way == 3 and derived:  # a file built from the keys of a salt derived from a guess
                (g, s), d = sorted(derived.items())[rng.randrange(len(derived))]
                body, tag = build(w, rng, d, s)
            else:  # a file of format 5.2.0, with the tag under the MAC key of a guess or any tag
                body = ("body", "520", 1 + rng.randrange(w.vs - 1), 1 + rng.randrange(w.vb - 1),
                        tuple(rng.randrange(w.vb) for _ in range(rng.randint(1, 2))))
                tag = rng.randrange(w.vk)
                if derived520 and rng.random() < 0.7:
                    tag = w.eval_R(sorted(derived520.values())[rng.randrange(len(derived520))] % w.vk, body) % w.vk
            if (j, body, tag) not in files:
                w.unseal(j, body, tag)
        elif r < 0.86:
            way = rng.randrange(4)
            if way == 0:  # a guess of the key of a key file: the keys of a salt, or the MAC key of 5.2.0
                g = rng.randrange(w.vk)
                if rng.random() < 0.25:
                    derived520[g] = w.eval_R(g, L520)
                    got.append(derived520[g])
                else:
                    s = 1 + rng.randrange(w.vs - 1)
                    derived[(g, s)] = {name(m): w.eval_R(g, m) for m in salt_messages(s)}
                    got.extend(derived[(g, s)].values())
            elif way == 1:  # a guess of a MAC key, at a body made
                w.eval_R(rng.randrange(w.vk), files[rng.randrange(len(files))][1])
            elif way == 2 and got:  # under a value got before: a body, a message of a mask key or of a salt
                key, pick = got[rng.randrange(len(got))] % w.vk, rng.randrange(3)
                if pick == 0:
                    msg = files[rng.randrange(len(files))][1]
                elif pick == 1:
                    msg = (rng.choice(("white", "tweak")), rng.randrange(3))
                else:
                    msg = rng.choice(salt_messages(1 + rng.randrange(w.vs - 1)) + [L520])
                got.append(w.eval_R(key, msg))
            else:  # a guess of a mask key
                got.append(w.eval_R(rng.randrange(w.vk), (rng.choice(("white", "tweak")), rng.randrange(3))))
        elif peek and w.made and rng.random() < 0.12:  # E under the key of a first layer, taken from the run
            f = w.made[rng.randrange(len(w.made))]
            x, o = f[6][rng.randrange(len(f[6]))]
            pick = rng.randrange(3)
            if pick == 0:
                w.eval_E(f[5][0], True, x)
            elif pick == 1:
                w.eval_E(f[5][0], False, o)
            else:
                w.eval_E(f[5][0], rng.random() < 0.5, rng.randrange(w.vw))
        else:
            keys = [d[("aes", l)] % w.va for _, d in sorted(derived.items()) for l in range(LAYERS)]
            key = keys[rng.randrange(len(keys))] if keys and rng.random() < 0.5 else rng.randrange(w.va)
            w.eval_E(key, rng.random() < 0.5, rng.randrange(w.vw))
    return w


def events_13(w):
    """The events of steps 1 to 3 of section 5.11 in a run of world 3."""
    ev = set()
    for key, msg, _ in w.a_R:
        if msg[0] in SALTED and any(w.K[j] == key for j in w.makers.get(msg[1], [])):
            ev.add("key of a key file")
        if (msg[0] == "body" and msg[1] == "530"
                and any(w.rho(j, ("mac", msg[2])) % w.vk == key for j in w.makers.get(msg[2], []))):
            ev.add("MAC key of an instance")
    if len(set(w.K)) < w.u:
        ev.add("two key files, one key")
    for s, js in w.makers.items():
        if len({w.rho(j, ("mac", s)) % w.vk for j in js}) < len(js):
            ev.add("one MAC key for one salt")
    return ev


def counts_13(w):
    """The counts of the derivation for the events of steps 1 to 3 in a run of world 3, in the form that
    the derivation takes their expected value: the attacker's evaluations times the key files that make
    the salt, over 2^k, and so on. The bound puts nu, which bounds the expected largest number of these
    key files, in the place of that number."""
    c = Counter()
    for key, msg, _ in w.a_R:
        if msg[0] in SALTED:
            c["key of a key file"] += len(w.makers.get(msg[1], [])) / w.vk
        elif msg[0] == "body" and msg[1] == "530":
            c["MAC key of an instance"] += len(w.makers.get(msg[2], [])) / w.vk
    c["two key files, one key"] = w.u * (w.u - 1) / (2 * w.vk)
    pairs = sum(1 for x in range(len(w.made)) for y in range(x) if w.made[x][1] != w.made[y][1])
    c["one MAC key for one salt"] = pairs / (w.vk * (w.vs - 1))
    for j, body, tag in w.submitted:
        if body[1] == "530" and j in w.makers[body[2]]:
            c["a file submitted passes"] += 1 / w.vk
        else:  # a foreign file: one of format 5.2.0, or one whose key file never makes its salt
            mm = w.mac_message(body)
            keys_tau = {key for key, msg, v in w.a_R if msg == body and v % w.vk == tag}
            cc = sum(1 for key, msg, v in w.a_R if msg == mm and v % w.vk in keys_tau)
            m1 = len(w.makers[body[2]]) if body[1] == "530" else 0
            c["a file submitted passes"] += (cc + len(keys_tau) + 2 + 2 * m1) / w.vk
    return c


def events_4(w):
    """The events of step 4 in a run of world 4."""
    ev = set()
    instances = {}
    for f in w.made:
        instances.setdefault((f[1], f[2]), f[5])
    keys = Counter(key for aes in instances.values() for key in aes)
    if any(keys[aes[0]] > 1 for aes in instances.values()):
        ev.add("key of a first layer is another key")
    for f in w.made:
        xs, os = [x for x, _ in f[6]], [o for _, o in f[6]]
        if len(set(xs)) < len(xs) or len(set(os)) < len(os):
            ev.add("within a file")
    for x in range(len(w.made)):
        for y in range(x):
            fa, fb = w.made[x], w.made[y]
            if (fa[1], fa[2]) == (fb[1], fb[2]) and ({i for i, _ in fa[6]} & {i for i, _ in fb[6]}
                                                     or {o for _, o in fa[6]} & {o for _, o in fb[6]}):
                ev.add("two files of one instance")
    for key, forward, x, v in w.a_E:
        for f in w.made:
            if f[5][0] == key:
                xs, os = {i for i, _ in f[6]}, {o for _, o in f[6]}
                if (x in xs or v in os) if forward else (x in os or v in xs):
                    ev.add("E meets a first layer")
    return ev


def compare(kind_a, kind_b, seeds, sizes, steps, events, with_checks, peek=False):
    """Runs the two worlds on the same seeds and returns, for every run, whether they differ, the events
    of the run of the second world, and the runs themselves."""
    out = []
    for seed in seeds:
        a = attack(World(kind_a, seed, *sizes), seed, steps, peek)
        b = attack(World(kind_b, seed, *sizes), seed, steps, peek)
        differ = a.trace != b.trace or (with_checks and a.checks() != b.checks())
        out.append((differ, events(b), b, a))
    return out


def salts_shared(w):
    """Whether the run has two files of one key file with one salt, a salt that two key files make, a key
    file that makes the salt of a foreign file submitted to it before, and a file of format 5.2.0."""
    one = len({(f[1], f[2]) for f in w.made}) < len(w.made)
    two = any(len(js) > 1 for js in w.makers.values())
    later, made, foreign = False, defaultdict(set), defaultdict(set)
    for entry in w.trace:
        if entry[0] == "seal":
            j, salt = entry[1], entry[2][2]
            later |= salt in foreign[j] and salt not in made[j]
            made[j].add(salt)
        elif entry[0] == "unseal" and entry[2][1] == "530" and entry[2][2] not in made[entry[1]]:
            foreign[entry[1]].add(entry[2][2])
    return one, two, later, any(body[1] == "520" for _, body, _ in w.submitted)


SIZES = (8, 8, 4, 2, 4)  # k, a, w, s, u: keys of 8 bits, words of 4 bits, three salts, four key files
STEPS, RUNS = 40, 1500

print(f"1. Steps 1 to 3 of section 5.11: k = {SIZES[0]}, a = {SIZES[1]}, words of {SIZES[2]} bits, "
      f"{2**SIZES[3] - 1} salts, {SIZES[4]} key files, {STEPS} queries and evaluations a run, {RUNS} runs")
seeds = range(RUNS)
deferred = compare("real", "defer", seeds, SIZES, STEPS, lambda w: set(), False)
bad = accepted_runs = 0
for differ, _, d, a in deferred:
    first = next((x for x, e in enumerate(a.trace) if e[0] == "unseal" and e[4] != "error"), None)
    if first is None:
        bad += differ or any(d.checks())
    else:
        accepted_runs += 1
        n = sum(1 for e in a.trace[:first] if e[0] == "unseal")
        bad += not (a.trace[:first] == d.trace[:first] and d.trace[first][4] == "error" and d.checks()[n]
                    and not any(d.checks()[:n]))
check(bad == 0, f"world 0 and world 0 with the checks at the end are alike until a file passes its check, in "
                f"{accepted_runs} runs with such a file, and alike in all answers in the other {RUNS - accepted_runs}")
runs = compare("prog", "w3", seeds, SIZES, STEPS, events_13, True)
shared = [salts_shared(w) for _, _, w, _ in runs]
print(f"        runs with two files of one key file with one salt: {sum(x[0] for x in shared)}; with a salt of two key "
      f"files: {sum(x[1] for x in shared)}; with a key file that makes the salt of a foreign file submitted to it before: "
      f"{sum(x[2] for x in shared)}; with a file of format 5.2.0 submitted: {sum(x[3] for x in shared)}")
unexplained = sum(1 for differ, ev, _, _ in runs if differ and not ev)
check(unexplained == 0, f"world 0 with R programmed and world 3 differ in {sum(r[0] for r in runs)} runs, all of them "
                        f"with an event of the list; {sum(1 for r in runs if not r[1])} runs without an event, "
                        f"alike in all answers and checks")
freq, count = Counter(), Counter()
for _, ev, w, _ in runs:
    for e in ev:
        freq[e] += 1
    if any(w.checks()):
        freq["a file submitted passes"] += 1
    count.update(counts_13(w))
for e in ("key of a key file", "MAC key of an instance", "two key files, one key", "one MAC key for one salt",
          "a file submitted passes"):
    f, c = freq[e] / RUNS, count[e] / RUNS
    sd = math.sqrt(max(f, 1 / RUNS) * (1 - f) / RUNS)
    check(f <= c + 5 * sd, f"{e}: in {f:.4f} of the runs of world 3, count of the derivation {c:.4f}")

SIZES4 = (12, 12, 10, 2, 4)
print(f"2. Step 4 of sections 5.10 and 5.11: k = {SIZES4[0]}, a = {SIZES4[1]}, words of {SIZES4[2]} bits, the same "
      f"salts, key files and attacker, which also evaluates E under keys of first layers taken from the run")
runs4 = compare("w3lazy", "w4", seeds, SIZES4, STEPS, events_4, False, True)
unexplained = sum(1 for differ, ev, _, _ in runs4 if differ and not ev)
kinds = Counter(e for _, ev, _, _ in runs4 for e in ev)
check(unexplained == 0, f"world 3 and world 4 differ in {sum(r[0] for r in runs4)} runs, all of them with an event of "
                        f"the list; {sum(1 for r in runs4 if not r[1])} runs without an event, alike in all answers")
print("        runs with each event: " + ", ".join(f"{e} {n}" for e, n in sorted(kinds.items())))

print("3. A wrong derivation is found")
wrong = compare("prog", "w3salt", seeds, SIZES, STEPS, events_13, True)
odd = [w for differ, ev, w, _ in wrong if differ and not ev]
check(odd and all(any(len(js) > 1 for js in w.makers.values()) for w in odd),
      f"a world 3 with one function for every salt, that of the first key file that makes it, differs from world 0 "
      f"in {len(odd)} runs without an event of the list, each of them with a salt that two key files make")
n_wrong = sum(1 for differ, ev, _, _ in runs4 if differ and not (ev - {"two files of one instance"}))
check(n_wrong > 0, f"step 4 without the event of two files of one instance leaves {n_wrong} runs that differ "
                   f"unexplained")


def search(seed, kind, sizes, budget):
    """Key files 0 .. u-1 make one file of one block each, the message 0. The attacker takes the salt that
    the most key files make, guesses keys 0, 1, 2, ... at its message of mac, checks each guess against
    the tag of every file with the salt, and confirms a tag that checks by decrypting the block."""
    w = World(kind, seed, *sizes)
    group = defaultdict(list)
    for j in range(w.u):
        body, tag = w.seal(j, [0])
        group[body[2]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    files = group[salt]
    g = evals = 0
    while evals + 1 + len(files) <= budget:
        mac = w.eval_R(g, ("mac", salt)) % w.vk
        evals += 1
        for body, tag in files:
            evals += 1
            if w.eval_R(mac, body) % w.vk == tag:
                d = {name(m): w.eval_R(g, m) for m in salt_messages(salt) if m[0] != "mac"}
                aes, mask = [d[("aes", l)] % w.va for l in range(LAYERS)], d[("mask",)] % w.vk
                white = [w.eval_R(mask, ("white", l)) % w.vb for l in range(LAYERS + 1)]
                T = w.eval_R(mask, ("tweak", 0)) % w.vb
                if core(w, aes, white, body[4][0] ^ T, False) ^ T ^ body[3] == d[("pad",)] % w.vw:
                    g += 1
                    return 1, len(files), g, len(w.a_R), len(w.a_E), any(w.K[j] < g for j in w.makers[salt])
        g += 1
    return 0, len(files), g, len(w.a_R), len(w.a_E), any(w.K[j] < g for j in w.makers[salt])


print("4. Attacks on the salts, beside the terms of the bound at these sizes")
sizes, budget, trials = (12, 12, 8, 3, 8), 512, 4000  # k, a, w, s, u
k, a, wb, s, u = sizes
ns = 2**s - 1
real = [search(seed, "real", sizes, budget) for seed in range(trials)]
ideal = [search(seed, "w4", sizes, budget) for seed in range(trials)]
p1, p0 = sum(r[0] for r in real) / trials, sum(r[0] for r in ideal) / trials
adv = p1 - p0
sd = math.sqrt((max(p1, 1 / trials) * (1 - p1) + max(p0, 1 / trials) * (1 - p0)) / trials)
qh, qe = max(r[3] for r in real + ideal), max(r[4] for r in real + ideal)
# G guesses fit the budget, M + 1 evaluations each, and one of the M keys is among them
expected = sum(1 - (1 - (budget // (1 + r[1])) / 2**k) ** r[1] for r in real) / trials
hit = sum(r[5] for r in real) / trials
counted = sum(r[2] * r[1] for r in real) / trials / 2**k  # guesses times the key files of the salt, over 2^k
v = nu(u, u, ns)
sigma = u  # files of one block, one for each key file
bound = (v * qh / 2**k + u * (u - 1) / 2 ** (k + 1) + 4 * sigma * qe / 2 ** (wb + a) + u * qh * qe / 2 ** (k + a)
         + 2 * sigma * (2 - 1) / 2**wb + 4 * sigma * (sigma - 1) / (2**wb * ns) + u * (LAYERS * u - 1) / 2**a)
spread = Counter(r[1] for r in real)
print(f"        {u} key files with a file each, {ns} salts; files M at the salt of the most key files: "
      + ", ".join(f"{m} in {n} runs" for m, n in sorted(spread.items())))
check(adv < qh / 2**k - 3 * sd and abs(adv - expected) < 5 * sd and adv <= bound,
      f"key search at that salt, q_h at most {qh}: advantage {adv:.4f}, expected {expected:.4f} from "
      f"1 - (1 - G/2^k)^M with G = q_h/(M + 1) guesses; q_h/2^k = {qh / 2**k:.4f}, nu q_h/2^k = {v * qh / 2**k:.4f} "
      f"(nu = {v:.3f}), the whole bound {bound:.4f}")
check(hit <= counted + 5 * sd and hit > 0.8 * counted,
      f"the guesses meet the key of a key file of the salt in {hit:.4f} of the runs, where the derivation counts "
      f"{counted:.4f}, every guess against all M key files of the salt: the guesses gain the factor M, and each "
      f"costs M + 1 evaluations of R")


def foreign(seed, sizes, way):
    """Key files 1 .. u-1 make one file each; key file 0 makes none and gets a file with the salt that the
    most of them make. The attacker evaluates R at the body of the file under every key, and at the
    message of its MAC key under half of the keys. way 0: a body of this format of its own, with the value
    that comes most often for the tag; way 1: the file of one of the key files of the salt; way 2: a body
    of format 5.2.0 of its own, as way 0. Returns the exact probability that key file 0 accepts the file,
    over its key (uniform, not one of the other keys) and the values of R that nobody has evaluated, and
    the count (c + w + 2 + 2m')/2^k of the derivation, with m' = 0 for format 5.2.0."""
    w = World("real", seed, *sizes)
    group = defaultdict(list)
    for j in range(1, w.u):
        body, tag = w.seal(j, [0])
        group[body[2]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    if way == 1:
        body, tag = group[salt][0]
        for key in range(w.vk):
            w.eval_R(key, body)
    else:
        body = ("body", "530" if way == 0 else "520", salt, 1 + H(seed, "my iv") % (w.vb - 1),
                (H(seed, "my block") % w.vb,))
        values = [w.eval_R(key, body) % w.vk for key in range(w.vk)]
        tag = Counter(values).most_common(1)[0][0]
    mm = w.mac_message(body)
    for key in range(w.vk // 2):
        w.eval_R(key, mm)
    known_x = {key: v % w.vk for key, msg, v in w.a_R if msg == body}  # R at x, as the attacker saw it
    for f in w.made:  # and as the format evaluated it: the tag of the file of a key file
        if f[3] == body:
            known_x.setdefault(w.Rb(w.K[f[1]], mm) % w.vk, f[4])
    known_m = {key: v % w.vk for key, msg, v in w.a_R if msg == mm}
    keys_tau = {key for key, v in known_x.items() if v == tag}
    fresh_mk = (len(keys_tau) + (w.vk - len(known_x)) / w.vk) / w.vk  # a MAC key that nobody evaluated
    total, n = 0.0, 0
    for key in range(w.vk):
        if key in w.K[1:]:
            continue
        n += 1
        if key in known_m:
            mk = known_m[key]
            total += (known_x[mk] == tag) if mk in known_x else 1 / w.vk
        else:
            total += fresh_mk
    a_tau = {key for key, msg, v in w.a_R if msg == body and v % w.vk == tag}
    c = sum(1 for key, v in known_m.items() if v in a_tau)
    m1 = len(w.makers[salt]) if body[1] == "530" else 0
    return total / n, (c + len(a_tau) + 2 + 2 * m1) / w.vk, c, len(a_tau), m1


sizes, trials = (8, 8, 4, 2, 7), 1500
for way, text in ((0, "a body of its own, the tag that its evaluations give most often"),
                  (1, "the file of a key file that makes the salt"),
                  (2, "a body of format 5.2.0 of its own, the tag that its evaluations give most often")):
    res = [foreign(seed, sizes, way) for seed in range(trials)]
    p, cnt = sum(r[0] for r in res) / trials, sum(r[1] for r in res) / trials
    check(p <= cnt, f"a foreign file, {text}: accepted with probability {p:.5f}, count (c + w + 2 + 2m')/2^k {cnt:.5f} "
                    f"(c {sum(r[2] for r in res) / trials:.2f}, w {sum(r[3] for r in res) / trials:.2f}, "
                    f"m' {sum(r[4] for r in res) / trials:.2f} on average)")


def meets(seed, way, sizes, q, n, qe):
    """One key file makes q files of n blocks in world 4, and the attacker evaluates E under qe keys.
    way "known": it is told the input of the first word of the first layer of the first file and puts it
    to E under each key.
    way "secret": it puts an input of its own to E under each key and evaluates R nowhere.
    way "guess": it evaluates R under qe guesses of a mask key at the messages of the first whitening and
    the first tweak, and puts to E under its i-th key the input of the first word that the i-th guess gives
    for the first block of the first file.
    Returns whether an evaluation meets a first layer; whether R was evaluated under the mask key and E
    under the key of the first layer of one salt; and whether an evaluation meets a first layer of a salt
    with both."""
    w = World("w4", seed, *sizes)
    rng = random.Random(H(seed, "meets", way))
    first = [rng.randrange(w.vb) for _ in range(n)]
    body, _ = w.seal(0, first)
    for _ in range(q - 1):
        w.seal(0, [rng.randrange(w.vb) for _ in range(n)])
    keys, guesses = rng.sample(range(w.va), qe), set()
    if way == "known":
        for g in keys:
            w.eval_E(g, True, w.made[0][6][0][0])
    elif way == "secret":
        for g in keys:
            w.eval_E(g, True, rng.randrange(w.vw))
    else:
        guesses = rng.sample(range(w.vk), qe)
        for g, mask in zip(keys, guesses):
            W0, T = w.eval_R(mask, ("white", 0)) % w.vb, w.eval_R(mask, ("tweak", 0)) % w.vb
            w.eval_E(g, True, w.words(first[0] ^ body[3] ^ T ^ W0)[0])
        guesses = set(guesses)
    both = {f[2] for f in w.made if f[5][0] in keys and w.rho(0, ("mask", f[2])) % w.vk in guesses}
    met_both = False
    for key, forward, x, v in w.a_E:
        for f in w.made:
            if f[5][0] == key and f[2] in both and (x in {i for i, _ in f[6]} or v in {o for _, o in f[6]}):
                met_both = True
    return "E meets a first layer" in events_4(w), bool(both), met_both


print("5. The count of an evaluation of E that meets a first layer, in world 4")
sizes, q, n, qe, trials = (8, 8, 6, 6, 1), 2, 2, 16, 20000  # k, a, w, s, u
k, a, wb = sizes[:3]
sigma = q * n
known_count = qe / 2**a
secret_count, guess_count = 2 * 2 * sigma * qe / (2**wb * 2**a), q * qe * qe / 2 ** (k + a)
res = {way: [meets(seed, way, sizes, q, n, qe) for seed in range(trials)] for way in ("known", "secret", "guess")}
rate = {way: [sum(r[i] for r in rs) / trials for i in range(3)] for way, rs in res.items()}
sd = {way: math.sqrt(max(rate[way][0], 1 / trials) / trials) for way in res}
print(f"        {q} files of {n} blocks of two words, AES keys of {a} bits, words of {wb} bits, mask keys of {k} bits, "
      f"q_e = {qe}, and {qe} guesses of a mask key for the attacker that guesses them")
check(rate["known"][0] <= known_count * (1 + 4 * sigma / 2**wb) + 3 * sd["known"]
      and rate["known"][0] > 0.9 * known_count - 3 * sd["known"],
      f"told the input of a word: an evaluation meets a first layer in {rate['known'][0]:.4f} of the runs; "
      f"q_e/2^a = {known_count:.4f}")
check(rate["secret"][0] <= secret_count + 3 * sd["secret"] and rate["secret"][0] > 0.7 * secret_count,
      f"not told it, no evaluation of R: in {rate['secret'][0]:.4f} of the runs; the count with secret tweaks, "
      f"2 (2 sigma) q_e/(2^w 2^a) = {secret_count:.4f}")
check(rate["guess"][0] <= secret_count + guess_count + 3 * sd["guess"]
      and abs(rate["guess"][1] - guess_count) < 0.25 * guess_count and rate["guess"][2] < 0.25 * guess_count,
      f"with guesses of the mask key: in {rate['guess'][0]:.4f} of the runs, within the two parts of the count, "
      f"{secret_count:.4f} + {guess_count:.4f}; R under the mask key and E under the key of the first layer of one "
      f"salt in {rate['guess'][1]:.4f}, where the count q q_mask q_e/2^(k+a) is {guess_count:.4f}; an evaluation "
      f"meets a first layer of such a salt in {rate['guess'][2]:.4f}")

sys.exit(1 if failed else 0)
