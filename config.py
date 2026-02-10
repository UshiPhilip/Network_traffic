
def sensitive_ports(logs):
    """
    return a list of IPs with sensitive ports.
    """
    sensitive_ports = ["22", "23", "3389"]
    return list(filter(lambda log: log[3] in sensitive_ports, logs))