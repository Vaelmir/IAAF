"""Demo evaluator: measures the target and prints a metric."""
import target


def main():
    value = target.metric()
    print(f"metric: {value}")


if __name__ == "__main__":
    main()
