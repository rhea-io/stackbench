"""The smoke plugin's guest side: an echo server on the server VF, a client in the client namespace."""
import json

from plugin import GuestPlugin, Server


class Smoke(GuestPlugin):
    def echo(self, ctx):
        return [f"{ctx.paths['variant']}/bin/stackbench-smoke-echo"]

    def stats(self, ctx):
        return ctx.work / "server-stats.json"

    def server(self, ctx):
        return Server([*self.echo(ctx), "serve", "--address", ctx.server_address, "--port", str(ctx.ports[0]),
                       "--owners", str(ctx.case["owners"]), "--max-owners", str(ctx.config["max_owners"]),
                       "--stats", str(self.stats(ctx))])

    def ready(self, ctx):
        argv = ctx.client_argv([*self.echo(ctx), "probe", "--address", ctx.server_address, "--port", str(ctx.ports[0])])
        return ctx.run(argv, "probe", 10)[0] == 0

    def client(self, ctx):
        report = ctx.out / "client.json"
        argv = ctx.client_argv([*self.echo(ctx), "client", "--address", ctx.server_address, "--port", str(ctx.ports[0]),
                                "--connections", str(ctx.config["connections"]), "--bytes", str(ctx.config["bytes"]),
                                "--out", str(report)])
        code, output = ctx.run(argv, "client", ctx.budget.client)
        return dict(code=code, output=output[-2000:], report=json.loads(report.read_text()) if report.exists() else None)

    def verdict(self, ctx, result):
        problems = []
        report = result["report"]
        if result["code"] != 0 or not report or not report["passed"]:
            problems.append(f"the echo client failed ({result['code']}): {result['output'][-400:]}")
        expected = ctx.config["connections"] * ctx.config["bytes"]
        if report and report["received"] != expected:
            problems.append(f"{report['received']} bytes echoed, {expected} sent")
        stats = json.loads(self.stats(ctx).read_text()) if self.stats(ctx).exists() else None
        if not stats or len(stats["owners"]) != ctx.case["owners"]:
            problems.append(f"server statistics {stats} do not list {ctx.case['owners']} owners")
        elif any(owner["accepted"] < 1 for owner in stats["owners"]):
            problems.append(f"an owner accepted no connection: {stats['owners']}")
        verdict = dict(passed=not problems, problems=problems, server=stats)
        (ctx.out / "verdict.json").write_text(json.dumps(verdict, indent=2) + "\n")
        return problems

    def refusal(self, ctx, record):
        expected = f"refusing {ctx.case['owners']} owners"
        return [] if expected in record["diagnostic"] else [f"no {expected!r} in the server's output"]


PLUGIN = Smoke()
