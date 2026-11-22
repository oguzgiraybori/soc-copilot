"""Generate obviously fake customer records for db-01 (no real personal data).

usage: gen_customers.py csv|sql
"""
import random
import sys

FIRST = ["Ada", "Can", "Deniz", "Ece", "Efe", "Mert", "Selin", "Zeynep", "Kaan", "Elif",
         "Jonas", "Mia", "Lukas", "Emma", "Noah", "Lea", "Finn", "Hanna", "Paul", "Lina"]
LAST = ["Yilmaz", "Kaya", "Demir", "Sahin", "Celik", "Arslan", "Muller", "Schmidt",
        "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Hoffmann"]
CITY = ["Ankara", "Istanbul", "Izmir", "Berlin", "Hamburg", "Munich", "Vienna", "Brussels"]

rng = random.Random(420)
rows = []
for i in range(1, 251):
    f, l = rng.choice(FIRST), rng.choice(LAST)
    rows.append((i, f"{f} {l}", f"{f.lower()}.{l.lower()}{i}@example.test",
                 rng.choice(CITY), f"FAKE-IBAN-{rng.randint(10**9, 10**10 - 1)}",
                 round(rng.uniform(100, 25000), 2)))

mode = sys.argv[1] if len(sys.argv) > 1 else "csv"
if mode == "csv":
    print("id,name,email,city,iban,balance")
    for r in rows:
        print(",".join(str(x) for x in r))
else:
    print("CREATE DATABASE IF NOT EXISTS crm;")
    print("USE crm;")
    print("CREATE TABLE IF NOT EXISTS customers (id INT PRIMARY KEY, name VARCHAR(80), "
          "email VARCHAR(120), city VARCHAR(40), iban VARCHAR(40), balance DECIMAL(10,2));")
    for r in rows:
        print("INSERT INTO customers VALUES ({}, '{}', '{}', '{}', '{}', {});".format(*r))
