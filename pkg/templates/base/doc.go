// Package base implements the Base Template: the mandatory set of
// tables and methods present in every SP. The Base Template supplies
// SPInfo, SPTemplates, Table, Column, Type, MethodID, AccessControl,
// SecretProtect, ACE, Authority, Certificates, the credential tables,
// and the Base Template methods (Get, Set, Next, Authenticate,
// GetACL, AddACE, RemoveACE, GenKey, GetPackage, SetPackage, …).
//
// Reference: TCG Storage Architecture Core Specification v2.01 §5.3
// "Base Template".
package base
