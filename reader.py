import csv

def load_csv(path):
    with open(path, "r") as logs:
        return [log for log in csv.reader(logs)]

def load_csv_generator(path):
    with open(path, "r") as logs:
        for log in csv.reader(logs):
            yield log