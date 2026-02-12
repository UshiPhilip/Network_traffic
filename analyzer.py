import config
import checks
import datetime
import reader

"""
Analyzing and identifying suspicions IPs
"""

def large_packets(logs):
    """
    return a list of IPs that have data that is larger than 5000 byts.
    """
    large_packets = [log[1] for log in logs if int(log[-1]) > 5000]
    return large_packets

def traffic_tagging(logs):
    """
    return a new list of IPs with a tag "LARGE" or "NORMAL" depends on the data's size.
    """
    tagged_logs = [log + ["LARGE"] if int(log[-1]) > 5000 else log + ["NORMAL"] for log in logs]
    return tagged_logs

def count_requests(logs):
    """
    return a dictionary of how meny requests each IP has.
    """
    requests = {}
    for log in logs:
        s_ip = log[1]
        if s_ip in requests:
            requests[s_ip] += 1
        else:
            requests[s_ip] = 1
    return requests

def port_to_protocol_mapping(logs):
    """
    return a dictionary each port which protocol it used.
    """
    return {log[3]: log[4] for log in logs}

def identifying_suspicions(logs):
    """
    return a dictionary that each IP has a list of suspicions.
    """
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
        suspicions_dict[s_ip] = lis_suspicion
    return suspicions_dict

def filtering_suspicions(logs):
    """
    return a dictionary only with IPs that have two or more suspicions.
    """
    sus_dict = identifying_suspicions(logs)
    filtered_suspicions = {}
    for key, value in sus_dict.items():
        if len(value) >= 2:
            filtered_suspicions.update({key: value})
    return filtered_suspicions

def get_hours_activity(logs):
    """
    return a list of only activity hours.
    """
    return list(map(lambda log: datetime.datetime.strptime(log[0], "%Y-%m-%d %H:%M:%S").hour, logs))

def package_size_conversion(logs):
    """
    return a list with converted size packets from bytes to kilobytes.
    """
    return list(map(lambda log: int(log[-1]) / 1024, logs))

def check_suspicions():
    """
    function check_suspicions returns a dictionary with lambda functions to check suspicions
    """
    suspicion_checks = {
        "NIGHT_ACTIVITY": lambda row: datetime.datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S").time() <= datetime.time(6,0,0),
        "EXTERNAL_IP": lambda row: not row[1].startswith("10.") and not row[1].startswith("192.168."),
        "SENSITIVE_PORT": lambda row: row[3] in ("22", "23", "3389"),
        "LARGE_PACKET": lambda row: int(row[5]) > 5000,
    }
    return suspicion_checks

def check_on_line(log, sus_dict):
    """
    return all suspicions that this log has
    """
    return list(filter(lambda name: sus_dict[name](log), sus_dict))

def processing_entire_log(logs):
    """
    return logs with one or more suspicions
    """
    sus_dict = check_suspicions()
    checked_logs = list(map(lambda log: (log, check_on_line(log, sus_dict)), logs))
    return list(filter(lambda x: len(x[1]) > 0, checked_logs))

def filtering_suspicions_logs(logs, sus_dict):
    for log in logs:
        if check_on_line(log, sus_dict):
            yield log

def add_suspicion_details(logs, sus_dict):
    """
    gets generator lines and return generator a tuple of log and suspicions details.
    """
    for log in logs:
        suspicions = check_on_line(log, sus_dict)
        if suspicions:
            yield (log, suspicions)

def count_suspicions_logs(logs, sus_dict):
    """
    gets a generator logs and returns a count og logs with suspicions.
    """
    return sum(1 for log in logs if check_on_line(log, sus_dict))

