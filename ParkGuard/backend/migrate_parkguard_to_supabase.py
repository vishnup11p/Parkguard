
"""Migrate ParkGuard SQLite data to Supabase PostgreSQL."""

import os
import sqlite3
import sys
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row


BASE_DIR = Path(__file__).resolve().parent

SQLITE_PATH = Path(
    os.getenv(
        "PARKGUARD_SQLITE_PATH",
        str(BASE_DIR / "parkguard-backup.db"),
    )
)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

TABLES = [
    "users",
    "vehicles",
    "zones",
    "gate_events",
    "violations",
    "payments",
    "alerts",
    "app_settings",
]


def sqlite_table_exists(conn, table):
    return conn.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table' AND name = ?
        """,
        (table,),
    ).fetchone() is not None


def get_postgres_columns(conn, table):
    rows = conn.execute(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = %s
        """,
        (table,),
    ).fetchall()

    return {row["column_name"] for row in rows}


def migrate_table(sqlite_conn, pg_conn, table):

    print(f"\nMigrating table: {table}")

    if not sqlite_table_exists(sqlite_conn, table):
        raise RuntimeError(
            f"SQLite source table does not exist: {table}"
        )

    # Get SQLite source columns
    source_columns = [
        row["name"]
        for row in sqlite_conn.execute(
            f'PRAGMA table_info("{table}")'
        )
    ]

    # Get PostgreSQL target columns
    target_columns = get_postgres_columns(
        pg_conn, table
    )

    common_columns = [
        column
        for column in source_columns
        if column in target_columns
    ]

    if not common_columns:
        raise RuntimeError(
            f"No matching columns found for {table}"
        )

    # Read source records
    rows = sqlite_conn.execute(
        f'SELECT * FROM "{table}"'
    ).fetchall()

    # Count target records before migration
    before_count = pg_conn.execute(
        sql.SQL("SELECT COUNT(*) AS n FROM {}").format(
            sql.Identifier(table)
        )
    ).fetchone()["n"]

    if rows:

        # Prepare PostgreSQL insert query
        query = sql.SQL(
            "INSERT INTO {} ({}) VALUES ({}) "
            "ON CONFLICT DO NOTHING"
        ).format(
            sql.Identifier(table),
            sql.SQL(", ").join(
                sql.Identifier(column)
                for column in common_columns
            ),
            sql.SQL(", ").join(
                sql.Placeholder()
                for _ in common_columns
            ),
        )

        values = []

        # Prepare every source row
        for index, row in enumerate(rows, start=1):

            row_values = []

            for column in common_columns:

                value = row[column]

                # Generate an ID for zones missing one.
                # This changes only the migration data,
                # not the original SQLite backup.
                if (
                    table == "zones"
                    and column == "id"
                    and value is None
                ):
                    value = f"ZONE-MIGRATED-{index:04d}"

                row_values.append(value)

            values.append(tuple(row_values))

        # Insert records into PostgreSQL
        with pg_conn.cursor() as cur:
            cur.executemany(query, values)

    # Count records after migration
    after_count = pg_conn.execute(
        sql.SQL("SELECT COUNT(*) AS n FROM {}").format(
            sql.Identifier(table)
        )
    ).fetchone()["n"]

    inserted = after_count - before_count
    skipped = len(rows) - inserted

    print(f"  Source records : {len(rows)}")
    print(f"  Before         : {before_count}")
    print(f"  Inserted       : {inserted}")
    print(f"  Skipped        : {skipped}")
    print(f"  After          : {after_count}")

    if after_count < before_count:
        raise RuntimeError(
            f"Target count unexpectedly decreased for {table}"
        )

    if inserted < 0 or inserted > len(rows):
        raise RuntimeError(
            f"Unexpected insertion count for {table}"
        )


def reset_identity_sequences(pg_conn):

    print("\nResetting identity sequences...")

    for table in ("users", "alerts"):

        columns = get_postgres_columns(
            pg_conn, table
        )

        if "id" not in columns:
            continue

        query = sql.SQL(
            """
            SELECT setval(
                pg_get_serial_sequence(%s, %s),
                COALESCE(MAX(id), 1),
                MAX(id) IS NOT NULL
            )
            FROM {}
            """
        ).format(
            sql.Identifier(table)
        )

        pg_conn.execute(
            query,
            (table, "id"),
        )

        print(f"  Sequence checked: {table}.id")


def main():

    print("=" * 45)
    print("PARKGUARD SQLITE TO SUPABASE MIGRATION")
    print("=" * 45)

    # Check source backup
    if not SQLITE_PATH.is_file():
        raise FileNotFoundError(
            f"SQLite backup not found: {SQLITE_PATH}"
        )

    # Check database URL
    if not DATABASE_URL:
        raise RuntimeError(
            "DATABASE_URL is not configured "
            "in this PowerShell session."
        )

    print(f"\nSQLite source: {SQLITE_PATH}")
    print("Connecting to Supabase...")

    sqlite_conn = sqlite3.connect(
        str(SQLITE_PATH)
    )

    sqlite_conn.row_factory = sqlite3.Row

    try:

        # PostgreSQL connection context:
        # successful completion commits;
        # an exception rolls back the transaction.
        with psycopg.connect(
            DATABASE_URL,
            row_factory=dict_row,
            connect_timeout=15,
            prepare_threshold=None,
        ) as pg_conn:

            for table in TABLES:
                migrate_table(
                    sqlite_conn,
                    pg_conn,
                    table,
                )

            reset_identity_sequences(pg_conn)

        print("\n" + "=" * 45)
        print("MIGRATION COMPLETED SUCCESSFULLY")
        print("=" * 45)

    finally:
        sqlite_conn.close()


if __name__ == "__main__":

    try:
        main()

    except Exception as exc:

        print("\n" + "=" * 45)
        print(
            f"MIGRATION FAILED: "
            f"{type(exc).__name__}: {exc}"
        )
        print("=" * 45)

        sys.exit(1)
