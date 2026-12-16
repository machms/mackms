# Edit these lowercase names, then refresh and save the script in MacKMS.
# Grant access to every table in a schema or list individual tables.
READ_SCHEMAS = {"hive.reports"}
READ_TABLES = {"hive.sales.orders"}
# Add specific fully qualified tables here to permit UPDATE. Empty denies all.
UPDATE_TABLES = set()


def readable(table):
    return table in READ_TABLES or table.rsplit(".", 1)[0] in READ_SCHEMAS


def intercept(ctx):
    operation = ctx["operation"]
    tables = ctx["tables"]  # Includes joined tables, subqueries and write targets.
    if operation == "select":
        return all(readable(t) for t in tables)
    if operation == "update":
        targets = ctx["targets"]
        return (bool(targets)
                and all(t in UPDATE_TABLES for t in targets)
                and all(t in targets or readable(t) for t in tables))
    return False
