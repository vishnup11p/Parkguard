
import sqlite3
import os
import psycopg

# Inspect original SQLite backup
sqlite_conn = sqlite3.connect("parkguard-backup.db")
sqlite_conn.row_factory = sqlite3.Row

print("\n--- SQLITE ZONES COLUMNS ---")
for row in sqlite_conn.execute("PRAGMA table_info(zones)"):
    print(dict(row))

print("\n--- SQLITE ZONES ROWS ---")
for row in sqlite_conn.execute("SELECT * FROM zones"):
    print(dict(row))

# Inspect Supabase PostgreSQL
pg_conn = psycopg.connect(os.environ["DATABASE_URL"])

print("\n--- SUPABASE ZONES COLUMNS ---")
rows = pg_conn.execute("""
    SELECT column_name, data_type, is_nullable, column_default
    FROM information_schema.columns
    WHERE table_schema = current_schema()
      AND table_name = 'zones'
    ORDER BY ordinal_position
""").fetchall()

for row in rows:
    print(row)

print("\n--- SUPABASE ZONES ROWS ---")
for row in pg_conn.execute("SELECT * FROM zones").fetchall():
    print(row)

sqlite_conn.close()
pg_conn.close()

print("\nSchema inspection completed.")
