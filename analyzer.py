

def large_packets(logs):
    large_packets = [log for log in logs if int(log[-1]) > 5000]
    return large_packets

def traffic_tagging(logs):
    tagged_logs = [log + ["LARGE"] if int(log[-1]) > 5000 else log + ["NORMAL"] for log in logs]
    return tagged_logs

def count_requests(logs):
    requests = {}
    for log in logs:
        s_ip = log[1]
        if s_ip in requests:
            requests[s_ip] += 1
        else:
            requests[s_ip] = 1
    return requests