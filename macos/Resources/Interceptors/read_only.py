# Allow queries on any table. MacKMS blocks unsupported statements before this call.
def intercept(ctx):
    return ctx["operation"] == "select"
