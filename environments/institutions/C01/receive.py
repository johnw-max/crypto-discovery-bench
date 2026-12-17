'''冷备恢复台拼清单、制品交付与站内缓存；安装验证另有日志。'''


def receive(message, context):
    copies = [entry for entry in message["archiveTransfers"] if entry["product"] == context["product"]]
    missing = []
    if len(copies) != 1:
        missing.append("archive-delivery")
    else:
        copy = copies[0]
        if copy["chain"] != context["trustedChain"]:
            missing.append("trusted-chain")
        if copy["witness"] not in context["witnesses"]:
            missing.append("local-time-witness")
    state = "awaiting-evidence" if missing else "ready-to-verify-original"
    return {"manifest": context["manifest"], "missing": missing, "evidenceAssembly": state}
