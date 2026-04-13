package uid

// This file is the machine-readable mirror of the Core Spec UID
// appendix. Every variable doc comment names the spec anchor that
// justifies the byte value; do not reorder or rename entries without
// updating dependents.
//
// References throughout this file:
//   - Core Spec §6.2  "Reserved UIDs"
//   - Core Spec §6.3  "Assigned UIDs", Tables 239–247.

// ---------------------------------------------------------------------
// Table 239 — Special Purpose UIDs
// ---------------------------------------------------------------------

// Null is the all-zero UID, used to represent "no UID".
// Ref: Core Spec §6.3 Table 239.
var Null = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

// ThisSP (SPUID) identifies the SP that owns the active session.
// Ref: Core Spec §6.3 Table 239.
var ThisSP = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01)

// SMUID is the Session Manager UID used as the InvokingID for
// Session Manager method calls (Properties, StartSession, …).
// Ref: Core Spec §6.3 Table 239; §5.2 "Session Manager Methods".
var SMUID = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF)

// Table 239 also lists 00-00-00-0B-00-00-00-01 as the sentinel stored
// in C_PIN.CharSet to mark "GenKey character set is not restricted".
// That is the same 8-byte value as RowCPINSID below; the named alias
// will be introduced when C_PIN column semantics are wired up (M6).

// ---------------------------------------------------------------------
// Table 240 — Table UIDs
//
// For each table we expose two UIDs: the UID of the table itself and
// the UID of its descriptor row in the Table table. By spec convention
// the row UID's low four bytes equal the high four bytes of the table
// UID.
// ---------------------------------------------------------------------

// TableTable is the UID of the Base Template's Table metadata table.
// Ref: Core Spec §6.3 Table 240.
var TableTable = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)

// TableTableRow is the descriptor row for TableTable inside the Table
// table. Ref: Core Spec §6.3 Table 240.
var TableTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01)

// SPInfoTable is the UID of the Base Template SPInfo table.
// Ref: Core Spec §6.3 Table 240.
var SPInfoTable = New(0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00)

// SPInfoTableRow is the descriptor row for SPInfoTable.
// Ref: Core Spec §6.3 Table 240.
var SPInfoTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02)

// SPTemplatesTable is the UID of the Base Template SPTemplates table.
// Ref: Core Spec §6.3 Table 240.
var SPTemplatesTable = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00)

// SPTemplatesTableRow is the descriptor row for SPTemplatesTable.
// Ref: Core Spec §6.3 Table 240.
var SPTemplatesTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03)

// ColumnTable is the UID of the Base Template Column table.
// Ref: Core Spec §6.3 Table 240.
var ColumnTable = New(0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00)

// ColumnTableRow is the descriptor row for ColumnTable.
// Ref: Core Spec §6.3 Table 240.
var ColumnTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04)

// TypeTable is the UID of the Base Template Type table.
// Ref: Core Spec §6.3 Table 240.
var TypeTable = New(0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00)

// TypeTableRow is the descriptor row for TypeTable.
// Ref: Core Spec §6.3 Table 240.
var TypeTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05)

// MethodIDTable is the UID of the Base Template MethodID table.
// Ref: Core Spec §6.3 Table 240.
var MethodIDTable = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00)

// MethodIDTableRow is the descriptor row for MethodIDTable.
// Ref: Core Spec §6.3 Table 240.
var MethodIDTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06)

// AccessControlTable is the UID of the Base Template AccessControl table.
// Ref: Core Spec §6.3 Table 240.
var AccessControlTable = New(0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00)

// AccessControlTableRow is the descriptor row for AccessControlTable.
// Ref: Core Spec §6.3 Table 240.
var AccessControlTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07)

// ACETable is the UID of the Base Template ACE table.
// Ref: Core Spec §6.3 Table 240.
var ACETable = New(0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00)

// ACETableRow is the descriptor row for ACETable.
// Ref: Core Spec §6.3 Table 240.
var ACETableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08)

// AuthorityTable is the UID of the Base Template Authority table.
// Ref: Core Spec §6.3 Table 240.
var AuthorityTable = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00)

// AuthorityTableRow is the descriptor row for AuthorityTable.
// Ref: Core Spec §6.3 Table 240.
var AuthorityTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x09)

// CertificatesTable is the UID of the Base Template Certificates table.
// Ref: Core Spec §6.3 Table 240.
var CertificatesTable = New(0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00)

// CertificatesTableRow is the descriptor row for CertificatesTable.
// Ref: Core Spec §6.3 Table 240.
var CertificatesTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0A)

// CPINTable is the UID of the Base Template C_PIN table.
// Ref: Core Spec §6.3 Table 240.
var CPINTable = New(0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x00)

// CPINTableRow is the descriptor row for CPINTable.
// Ref: Core Spec §6.3 Table 240.
var CPINTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0B)

// SecretProtectTable is the UID of the Base Template SecretProtect table.
// Ref: Core Spec §6.3 Table 240.
var SecretProtectTable = New(0x00, 0x00, 0x00, 0x1D, 0x00, 0x00, 0x00, 0x00)

// SecretProtectTableRow is the descriptor row for SecretProtectTable.
// Ref: Core Spec §6.3 Table 240.
var SecretProtectTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1D)

// TPerInfoTable is the UID of the Admin Template TPerInfo table.
// Ref: Core Spec §6.3 Table 240.
var TPerInfoTable = New(0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00)

// TPerInfoTableRow is the descriptor row for TPerInfoTable.
// Ref: Core Spec §6.3 Table 240.
var TPerInfoTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x01)

// CryptoSuiteTable is the UID of the Admin Template CryptoSuite table.
// Ref: Core Spec §6.3 Table 240.
var CryptoSuiteTable = New(0x00, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00)

// CryptoSuiteTableRow is the descriptor row for CryptoSuiteTable.
// Ref: Core Spec §6.3 Table 240.
var CryptoSuiteTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x03)

// TemplateTable is the UID of the Admin Template Template table.
// Ref: Core Spec §6.3 Table 240.
var TemplateTable = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00)

// TemplateTableRow is the descriptor row for TemplateTable.
// Ref: Core Spec §6.3 Table 240.
var TemplateTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x04)

// SPTable is the UID of the Admin Template SP table.
// Ref: Core Spec §6.3 Table 240.
var SPTable = New(0x00, 0x00, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00)

// SPTableRow is the descriptor row for SPTable.
// Ref: Core Spec §6.3 Table 240.
var SPTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x05)

// ClockTimeTable is the UID of the Clock Template ClockTime table.
// Ref: Core Spec §6.3 Table 240.
var ClockTimeTable = New(0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00)

// ClockTimeTableRow is the descriptor row for ClockTimeTable.
// Ref: Core Spec §6.3 Table 240.
var ClockTimeTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x04, 0x01)

// LogTable is the UID of the Log Template Log table.
// Ref: Core Spec §6.3 Table 240.
var LogTable = New(0x00, 0x00, 0x0A, 0x01, 0x00, 0x00, 0x00, 0x00)

// LogTableRow is the descriptor row for LogTable.
// Ref: Core Spec §6.3 Table 240.
var LogTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0A, 0x01)

// LogListTable is the UID of the Log Template LogList table.
// Ref: Core Spec §6.3 Table 240.
var LogListTable = New(0x00, 0x00, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x00)

// LogListTableRow is the descriptor row for LogListTable.
// Ref: Core Spec §6.3 Table 240.
var LogListTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0A, 0x02)

// LockingInfoTable is the UID of the Locking Template LockingInfo table.
// Ref: Core Spec §6.3 Table 240.
var LockingInfoTable = New(0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00)

// LockingInfoTableRow is the descriptor row for LockingInfoTable.
// Ref: Core Spec §6.3 Table 240.
var LockingInfoTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x01)

// LockingTable is the UID of the Locking Template Locking table.
// Ref: Core Spec §6.3 Table 240.
var LockingTable = New(0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00)

// LockingTableRow is the descriptor row for LockingTable.
// Ref: Core Spec §6.3 Table 240.
var LockingTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x02)

// MBRControlTable is the UID of the Locking Template MBRControl table.
// Ref: Core Spec §6.3 Table 240.
var MBRControlTable = New(0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x00, 0x00)

// MBRControlTableRow is the descriptor row for MBRControlTable.
// Ref: Core Spec §6.3 Table 240.
var MBRControlTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x03)

// MBRTable is the UID of the Locking Template MBR byte table.
// Ref: Core Spec §6.3 Table 240.
var MBRTable = New(0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00)

// MBRTableRow is the descriptor row for MBRTable.
// Ref: Core Spec §6.3 Table 240.
var MBRTableRow = New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x04)

// ---------------------------------------------------------------------
// Table 241 — Session Manager Method UIDs
// ---------------------------------------------------------------------

// MethodProperties is the Session Manager Properties method UID.
// Ref: Core Spec §6.3 Table 241; §5.2.2.
var MethodProperties = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x01)

// MethodStartSession is the Session Manager StartSession method UID.
// Ref: Core Spec §6.3 Table 241; §5.2.3.1.
var MethodStartSession = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x02)

// MethodSyncSession is the Session Manager SyncSession method UID.
// Ref: Core Spec §6.3 Table 241; §5.2.3.2.
var MethodSyncSession = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x03)

// MethodStartTrustedSession is the Session Manager StartTrustedSession
// method UID. Ref: Core Spec §6.3 Table 241; §5.2.3.3.
var MethodStartTrustedSession = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x04)

// MethodSyncTrustedSession is the Session Manager SyncTrustedSession
// method UID. Ref: Core Spec §6.3 Table 241; §5.2.3.4.
var MethodSyncTrustedSession = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x05)

// MethodCloseSession is the Session Manager CloseSession method UID.
// Ref: Core Spec §6.3 Table 241; §5.2.3.5.
var MethodCloseSession = New(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x06)

// ---------------------------------------------------------------------
// Table 242 — MethodID UIDs (Base, Admin, Crypto)
// ---------------------------------------------------------------------

// MethodDeleteSP is the Base Template DeleteSP method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodDeleteSP = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01)

// MethodCreateTable is the Base Template CreateTable method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodCreateTable = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02)

// MethodDelete is the Base Template Delete (object) method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodDelete = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x03)

// MethodCreateRow is the Base Template CreateRow method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodCreateRow = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04)

// MethodDeleteRow is the Base Template DeleteRow method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodDeleteRow = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x05)

// MethodNext is the Base Template Next method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodNext = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x08)

// MethodGetFreeSpace is the Base Template GetFreeSpace method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGetFreeSpace = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x09)

// MethodGetFreeRows is the Base Template GetFreeRows method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGetFreeRows = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0A)

// MethodDeleteMethod is the Base Template DeleteMethod meta-method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodDeleteMethod = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0B)

// MethodGetACL is the Base Template GetACL method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGetACL = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0D)

// MethodAddACE is the Base Template AddACE method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodAddACE = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0E)

// MethodRemoveACE is the Base Template RemoveACE method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodRemoveACE = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0F)

// MethodGenKey is the Base Template GenKey method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGenKey = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x10)

// MethodGetPackage is the Base Template GetPackage method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGetPackage = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x12)

// MethodSetPackage is the Base Template SetPackage method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodSetPackage = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x13)

// MethodGet is the Base Template Get method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodGet = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x16)

// MethodSet is the Base Template Set method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodSet = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x17)

// MethodAuthenticate is the Base Template Authenticate method UID.
// Ref: Core Spec §6.3 Table 242.
var MethodAuthenticate = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x1C)

// MethodIssueSP is the Admin Template IssueSP method UID.
// Ref: Core Spec §6.3 Table 242; §5.4.3.1.
var MethodIssueSP = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x02, 0x01)

// MethodRandom is the Crypto Template Random method UID.
// Ref: Core Spec §6.3 Table 242; §5.6.4.1.
var MethodRandom = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x06, 0x01)

// MethodSalt is the Crypto Template Salt method UID.
// Ref: Core Spec §6.3 Table 242; §5.6.4.2.
var MethodSalt = New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x06, 0x02)

// ---------------------------------------------------------------------
// Table 243 — Authority UIDs (Base + Admin)
// ---------------------------------------------------------------------

// AuthAnybody is the Base Template "Anybody" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthAnybody = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x01)

// AuthAdmins is the Base Template "Admins" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthAdmins = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x02)

// AuthMakers is the Base Template "Makers" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthMakers = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x03)

// AuthMakerSymK is the Base Template "MakerSymK" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthMakerSymK = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x04)

// AuthMakerPuK is the Base Template "MakerPuK" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthMakerPuK = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x05)

// AuthSID is the Base Template "SID" (Secure ID) authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthSID = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x06)

// AuthTPerSign is the Base Template "TPerSign" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthTPerSign = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x07)

// AuthTPerExch is the Base Template "TPerExch" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthTPerExch = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x08)

// AuthAdminExch is the Base Template "AdminExch" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthAdminExch = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x09)

// AuthIssuers is the Admin Template "Issuers" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthIssuers = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x01)

// AuthEditors is the Admin Template "Editors" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthEditors = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x02)

// AuthDeleters is the Admin Template "Deleters" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthDeleters = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x03)

// AuthServers is the Admin Template "Servers" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthServers = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x04)

// AuthReserve0 is the Admin Template "Reserve0" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthReserve0 = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x05)

// AuthReserve1 is the Admin Template "Reserve1" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthReserve1 = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x06)

// AuthReserve2 is the Admin Template "Reserve2" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthReserve2 = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x07)

// AuthReserve3 is the Admin Template "Reserve3" authority UID.
// Ref: Core Spec §6.3 Table 243.
var AuthReserve3 = New(0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x08)

// ---------------------------------------------------------------------
// Table 244 — Single Row Table Row UIDs
// ---------------------------------------------------------------------

// RowSPInfo is the UID of the SPInfo singleton row.
// Ref: Core Spec §6.3 Table 244.
var RowSPInfo = New(0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01)

// RowTPerInfo is the UID of the TPerInfo singleton row.
// Ref: Core Spec §6.3 Table 244.
var RowTPerInfo = New(0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01)

// RowLockingInfo is the UID of the LockingInfo singleton row.
// Ref: Core Spec §6.3 Table 244.
var RowLockingInfo = New(0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x01)

// RowMBRControl is the UID of the MBRControl singleton row.
// Ref: Core Spec §6.3 Table 244.
var RowMBRControl = New(0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x00, 0x01)

// ---------------------------------------------------------------------
// Table 245 — Table Default Rows
// ---------------------------------------------------------------------

// RowCPINSID is the UID of the preinstalled C_PIN row named "SID".
// Ref: Core Spec §6.3 Table 245.
var RowCPINSID = New(0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01)

// RowSPAdmin is the UID of the SP-table row that describes the Admin SP.
// Ref: Core Spec §6.3 Table 245.
var RowSPAdmin = New(0x00, 0x00, 0x02, 0x05, 0x00, 0x00, 0x00, 0x01)

// RowClockTimeClock is the UID of the preinstalled ClockTime row named
// "Clock". Ref: Core Spec §6.3 Table 245.
var RowClockTimeClock = New(0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01)

// RowLogListLog is the UID of the preinstalled LogList row named "Log".
// Ref: Core Spec §6.3 Table 245.
var RowLogListLog = New(0x00, 0x00, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x01)

// RowLockingGlobalRange is the UID of the Locking table's Global Range
// row. Ref: Core Spec §6.3 Table 245.
var RowLockingGlobalRange = New(0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00, 0x01)

// ---------------------------------------------------------------------
// Table 246 — Template Table UIDs (Admin SP Template table rows)
// ---------------------------------------------------------------------

// TemplateBase is the Template-table row describing the Base template.
// Ref: Core Spec §6.3 Table 246.
var TemplateBase = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01)

// TemplateAdmin is the Template-table row describing the Admin template.
// Ref: Core Spec §6.3 Table 246.
var TemplateAdmin = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x02)

// TemplateClock is the Template-table row describing the Clock template.
// Ref: Core Spec §6.3 Table 246.
var TemplateClock = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x03)

// TemplateCrypto is the Template-table row describing the Crypto template.
// Ref: Core Spec §6.3 Table 246.
var TemplateCrypto = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x04)

// TemplateLog is the Template-table row describing the Log template.
// Ref: Core Spec §6.3 Table 246.
var TemplateLog = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x05)

// TemplateLocking is the Template-table row describing the Locking template.
// Ref: Core Spec §6.3 Table 246.
var TemplateLocking = New(0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x06)

// ---------------------------------------------------------------------
// Table 247 — SPTemplates Table UIDs (per-SP SPTemplates table rows)
// ---------------------------------------------------------------------

// SPTemplateBase is the SPTemplates-table row for the Base template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateBase = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01)

// SPTemplateAdmin is the SPTemplates-table row for the Admin template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateAdmin = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02)

// SPTemplateClock is the SPTemplates-table row for the Clock template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateClock = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03)

// SPTemplateCrypto is the SPTemplates-table row for the Crypto template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateCrypto = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04)

// SPTemplateLog is the SPTemplates-table row for the Log template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateLog = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05)

// SPTemplateLocking is the SPTemplates-table row for the Locking template.
// Ref: Core Spec §6.3 Table 247.
var SPTemplateLocking = New(0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x06)
