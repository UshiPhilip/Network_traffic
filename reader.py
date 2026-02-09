import csv

def load_csv(path):
    with open(path, "r") as logs:
        return [log for log in csv.reader(logs)]

def get_external_ip(logs):
    external_ip = [log[1] for log in logs if not log[1].startswith("192.168.") and not log[1].startswith("10.")]
    return external_ip

def sensitive_ports(logs):
    sensitive_ports = [log for log in logs if log[3] in ["22", "23", "3389"]]
    return sensitive_ports

def large_packets(logs):
    large_packets = [log for log in logs if int(log[-1]) > 5000]
    return large_packets

def traffic_tagging(logs):
    tagged_logs = [log + ["LARGE"] if int(log[-1]) > 5000 else log + ["NORMAL"] for log in logs]
    return tagged_logs