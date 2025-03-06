import logging
import os
import re
import sys

from csv import DictReader, DictWriter, QUOTE_ALL
from fcntl import LOCK_EX, flock
from hashlib import sha256
from itertools import chain
from mailbox import Maildir
from os.path import join, expanduser
from pathlib import Path
from shutil import copyfileobj
from stat import S_IMODE
from tempfile import NamedTemporaryFile

angle = re.compile(r"<([^<>]*)>")

logging.basicConfig(stream=sys.stdout, level=logging.INFO)

logger = logging.getLogger(__name__)

maildir_base = expanduser("~/mail/junk")

git_base = expanduser("~/src/github.com/lorenzleutgeb/junk")
proof = join(git_base, "proof")
csv_path = join(git_base, "junk.csv")
allowed_domains_path = join(git_base, "allowed-domains.txt")
freemail_providers_path = join(git_base, "freemail-providers.txt")

with open(allowed_domains_path, encoding="utf-8") as fd:
    allowed_domains = {
        ".".join(reversed(domain.split(".")))
        for line in fd
        if (domain := line.strip().lower())
    }

with open(freemail_providers_path, encoding="utf-8") as fd:
    freemail_providers = {line.strip().lower() for line in fd} - {""}


def domain_allowlist_reason(domain):
    domain = domain.lower()
    while domain:
        if domain in allowed_domains:
            return f"{domain} is allowlisted"
        label, _, suffix = domain.partition(".")
        if label in freemail_providers and suffix and suffix.count(".") <= 1:
            return f"{domain} matches freemail provider {label}"
        domain = suffix
    return None


db = dict()


def read_blocklist():
    logger.info("Reading CSV file.")
    with open(csv_path, newline="") as fd:
        reader = DictReader(
            fd, fieldnames=["pattern", "reason"], delimiter=",", quotechar='"'
        )
        for row in reader:
            pattern = row["pattern"]
            if pattern.startswith("*@") and (reason := domain_allowlist_reason(pattern[2:])):
                logger.info("Removing wildcard block %s because %s", pattern, reason)
                continue
            db[pattern] = row


def write_blocklist():
    logger.info("Writing CSV file.")
    mode = S_IMODE(os.stat(csv_path).st_mode)
    temporary = NamedTemporaryFile(mode="w", newline="", dir=git_base, delete=False)
    try:
        with temporary as fd:
            os.fchmod(fd.fileno(), mode)
            writer = DictWriter(fd, fieldnames=["pattern", "reason"], quoting=QUOTE_ALL)
            for pattern in sorted(db):
                writer.writerow(db[pattern])
            fd.flush()
            os.fsync(fd.fileno())
        os.replace(temporary.name, csv_path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)


def block(
    pattern,
    reason,
):
    row = db.get(pattern)
    if row is None:
        logger.info(pattern)
        db[pattern] = {"pattern": pattern, "reason": reason}
        return True
    if (row["reason"] or "").strip():
        logger.info("Already blocked: " + pattern)
        return False
    logger.info("Adding proof for: %s", pattern)
    row["reason"] = reason
    return True


def digest(fd):
    buf = sha256()
    while chunk := fd.read(8192):
        buf.update(chunk)
    return buf.hexdigest()


def domain_block_pattern(address, domain):
    if reason := domain_allowlist_reason(domain):
        logger.info("Skipping domain block for %s because %s", domain, reason)
        return address
    return "*@" + domain


def block_message(item, fd, by_domain):
    reason = digest(fd)
    copy = False
    processed = False
    for address in addresses(item):
        local, _, domain = address.rpartition("@")
        if not local or not domain:
            continue
        pattern = domain_block_pattern(address, domain) if by_domain else address
        copy |= block(pattern, reason)
        processed = True
    if copy:
        fd.seek(0)
        with open(join(proof, reason + ".eml"), "wb") as fd2:
            copyfileobj(fd, fd2)
            fd2.flush()
            os.fsync(fd2.fileno())
    return processed


def addresses(item):
    return chain.from_iterable(
        angle.findall(str(item.get(field, "")))
        for field in ("from", "reply-to", "cc")
    )


def main():
    repo_fd = os.open(git_base, os.O_RDONLY)
    try:
        flock(repo_fd, LOCK_EX)
        read_blocklist()
        processed = []
        for folder in ("domain", "sender"):
            path = join(maildir_base, folder)
            logger.info("Processing messages at %s", path)
            mbox = Maildir(path)
            for key, msg in mbox.items():
                identifier = msg["message-id"] or key
                logger.info("Processing message %s", identifier)
                with mbox.get_file(key) as fd:
                    if block_message(msg, fd, by_domain=folder == "domain"):
                        processed.append((mbox, key, identifier))
                    else:
                        logger.info("Keeping message %s because it has no blockable address", identifier)

        if processed:
            proof_fd = os.open(proof, os.O_RDONLY)
            try:
                os.fsync(proof_fd)
            finally:
                os.close(proof_fd)
        write_blocklist()
        os.fsync(repo_fd)
        for mbox, key, identifier in processed:
            mbox.discard(key)
            logger.info("Removed message %s from the local Maildir", identifier)
    finally:
        os.close(repo_fd)


if __name__ == "__main__":
    main()
