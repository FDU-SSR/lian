import argparse

from report_writer import save_report


def prepare_path(path):
    return path


def create_report(requested):
    destination = prepare_path(requested)
    save_report(destination)


def create_default_report(requested):
    destination = prepare_path(requested)
    destination = "default.csv"
    save_report(destination)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="report.csv")
    parser.add_argument("--force-default", action="store_true")
    args = parser.parse_args()
    requested = args.output
    if args.force_default:
        create_default_report(requested)
    else:
        create_report(requested)


if __name__ == "__main__":
    main()
