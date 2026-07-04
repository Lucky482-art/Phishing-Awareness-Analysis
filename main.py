from analyzer import analyze_message
from samples import SAFE_MESSAGE, PHISHING_MESSAGE


def print_result(message):

    risk, flags = analyze_message(message)

    print("\n" + "=" * 60)
    print("PHISHING ANALYSIS REPORT")
    print("=" * 60)

    print("\nMessage\n")
    print(message)

    print("\nRisk Level :", risk)

    if flags:
        print("\nRed Flags Found")

        for i, flag in enumerate(flags, start=1):
            print(f"{i}. {flag}")

        print("\nWhy is it unsafe?")

        print(
            "This message contains characteristics commonly used in phishing attacks."
        )

        print(
            "Attackers often use urgency, fake links, account verification requests, and rewards to trick users."
        )

    else:
        print("\nNo phishing indicators detected.")

    print("=" * 60)


def menu():

    while True:

        print("\nPHISHING AWARENESS ANALYZER")
        print("1. Analyze your own message")
        print("2. Analyze sample phishing email")
        print("3. Analyze sample safe email")
        print("4. Exit")

        choice = input("\nEnter choice: ")

        if choice == "1":

            print("\nPaste the email/message below:\n")

            msg = input()

            print_result(msg)

        elif choice == "2":

            print_result(PHISHING_MESSAGE)

        elif choice == "3":

            print_result(SAFE_MESSAGE)

        elif choice == "4":

            print("Thank you!")

            break

        else:

            print("Invalid choice.")


if __name__ == "__main__":
    menu()