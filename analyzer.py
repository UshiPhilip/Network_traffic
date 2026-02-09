

def large_packets(logs):
    large_packets = [log for log in logs if int(log[-1]) > 5000]
    return large_packets

def traffic_tagging(logs):
    tagged_logs = [log + ["LARGE"] if int(log[-1]) > 5000 else log + ["NORMAL"] for log in logs]
    return tagged_logs