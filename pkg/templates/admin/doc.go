// Package admin implements the Admin Template: TPerInfo, Template and
// SP tables, plus the IssueSP method used exclusively by the Admin
// SP. Pyrite SSC uses Manufactured SPs and therefore does not invoke
// IssueSP; the method is still exposed for callers that conform to
// the Core Spec Issued SP life-cycle.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §5.4
// "Admin Template".
package admin
