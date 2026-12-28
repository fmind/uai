package uai_test

import (
	"fmt"

	"github.com/fmind/uai"
)

func ExampleErrorCode_ExitCode() {
	fmt.Println(uai.CodeUsage.ExitCode(), uai.CodeRateLimited.ExitCode(), uai.CodeTimeout.ExitCode())
	// Output:
	// 2 7 124
}
