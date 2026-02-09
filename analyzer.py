import config
import checks

def large_packets(logs):
    large_packets = [log[1] for log in logs if int(log[-1]) > 5000]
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

def port_to_protocol_mapping(logs):
    ports_mapping = {}
    for log in logs:
        port = log[3]
        protocol = log[4]
        ports_mapping[port] = protocol
    return ports_mapping

def identifying_suspicions(logs):
    EXTERNAL = checks.get_external_ip(logs)
    SENSITIVE = config.sensitive_ports(logs)
    LARGE = large_packets(logs)
    NIGHT = checks.night_activity(logs)
    suspicions_dict = {}
    for log in logs:
        lis_suspicion = []
        s_ip = log[1]
        if s_ip in EXTERNAL:
            lis_suspicion.append("EXTERNAL_IP")
        if s_ip in SENSITIVE:
            lis_suspicion.append("SENSITIVE_PORT")
        if s_ip in LARGE:
            lis_suspicion.append("LARGE_PACKET")
        if s_ip in NIGHT:
            lis_suspicion.append("NIGHT_ACTIVITY")
        if lis_suspicion:
            suspicions_dict[s_ip] = lis_suspicion
    return suspicions_dict

def filtering_suspicions(logs):
    sus_dict = identifying_suspicions(logs)
    filtered_suspicions = {}
    for key, value in sus_dict.items():
        if len(value) >= 2:
            filtered_suspicions.update({key: value})
    return filtered_suspicions