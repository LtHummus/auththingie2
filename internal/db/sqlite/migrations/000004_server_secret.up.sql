CREATE TABLE key_derivation (
    id INTEGER PRIMARY KEY,
    salt BLOB NOT NULL,
    iterations INTEGER NOT NULL
);

INSERT INTO key_derivation (id, salt, iterations) VALUES (1, randomblob(32), 600000);
