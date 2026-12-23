package region

// DisplayName returns the human zone name used by the customer account
// console (docs/CUSTOMER-CONSOLE-BUILD.md §4.1). Unknown ids show the id.
func DisplayName(id string) string {
	switch id {
	case "cn-gd":
		return "Guangdong"
	case "cn-bj":
		return "Beijing"
	case "us-east":
		return "US East"
	case "us-west":
		return "US West"
	case "sg":
		return "Singapore"
	default:
		return id
	}
}
