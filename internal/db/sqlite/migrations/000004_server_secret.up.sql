CREATE TABLE key_derivation (
    id INTEGER PRIMARY KEY,
    salt BLOB NOT NULL,
    iterations INTEGER NOT NULL
);

-- generate a salt for us using sqlite's built in `randomblob` function. according to a random
-- post i found on the cryptography stackexchange, this should be fine and a CSPRNG is not actually
-- required for salt generation. i hope they're right:
-- https://crypto.stackexchange.com/questions/35576/do-i-need-to-use-a-csprng-when-creating-salts-for-user-accounts
INSERT INTO key_derivation (id, salt, iterations) VALUES (1, randomblob(32), 600000);
