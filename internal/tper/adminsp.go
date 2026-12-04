package tper

import (
	"math/bits"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// The columns of the tables of the Base template, which every SP has, as
// the Core Spec describes them.
var (
	// tableColumns are those of the Table table, with the granularities
	// of byte table access that Pyrite adds.
	tableColumns = []column{ // Ref: Core Spec §5.3.2.3, Table 171; Pyrite SSC v2.01 §5.3.1, Table 45
		schema.TableUID:                          {"UID", typeUID},
		schema.TableName:                         {"Name", typeName},
		schema.TableCommonName:                   {"CommonName", typeName},
		schema.TableTemplateID:                   {"TemplateID", typeObjectRef},
		schema.TableKind:                         {"Kind", typeTableKind},
		schema.TableColumn:                       {"Column", typeObjectRef},
		schema.TableNumColumns:                   {"NumColumns", typeUinteger4},
		schema.TableRows:                         {"Rows", typeUinteger4},
		schema.TableRowsFree:                     {"RowsFree", typeUinteger4},
		schema.TableRowBytes:                     {"RowBytes", typeUinteger4},
		schema.TableLastID:                       {"LastID", typeUID},
		schema.TableMinSize:                      {"MinSize", typeUinteger4},
		schema.TableMaxSize:                      {"MaxSize", typeUinteger4},
		schema.TableMandatoryWriteGranularity:    {"MandatoryWriteGranularity", typeUinteger4},
		schema.TableRecommendedAccessGranularity: {"RecommendedAccessGranularity", typeUinteger4},
	}
	spInfoColumns = []column{ // Ref: Core Spec §5.3.2.1, Table 169
		schema.SPInfoUID:              {"UID", typeUID},
		schema.SPInfoSPID:             {"SPID", typeUID},
		schema.SPInfoName:             {"Name", typeName},
		schema.SPInfoSize:             {"Size", typeUinteger8},
		schema.SPInfoSizeInUse:        {"SizeInUse", typeUinteger8},
		schema.SPInfoSPSessionTimeout: {"SPSessionTimeout", typeUinteger4},
		schema.SPInfoEnabled:          {"Enabled", typeBoolean},
	}
	spTemplatesColumns = []column{ // Ref: Core Spec §5.3.2.2, Table 170
		schema.SPTemplatesUID:        {"UID", typeUID},
		schema.SPTemplatesTemplateID: {"TemplateID", typeObjectRef},
		schema.SPTemplatesName:       {"Name", typeName},
		schema.SPTemplatesVersion:    {"Version", typeBytes4},
	}
	methodIDColumns = []column{ // Ref: Core Spec §5.3.2.6, Table 174
		schema.MethodIDUID:        {"UID", typeUID},
		schema.MethodIDName:       {"Name", typeName},
		schema.MethodIDCommonName: {"CommonName", typeName},
		schema.MethodIDTemplateID: {"TemplateID", typeObjectRef},
	}
	accessControlColumns = []column{ // Ref: Core Spec §5.3.2.7, Table 175
		schema.AccessControlUID:             {"UID", typeUID},
		schema.AccessControlInvokingID:      {"InvokingID", typeTableOrObjectRef},
		schema.AccessControlMethodID:        {"MethodID", typeObjectRef},
		schema.AccessControlCommonName:      {"CommonName", typeName},
		schema.AccessControlACL:             {"ACL", typeACL},
		schema.AccessControlLog:             {"Log", typeLogSelect},
		schema.AccessControlAddACEACL:       {"AddACEACL", typeACL},
		schema.AccessControlRemoveACEACL:    {"RemoveACEACL", typeACL},
		schema.AccessControlGetACLACL:       {"GetACLACL", typeACL},
		schema.AccessControlDeleteMethodACL: {"DeleteMethodACL", typeACL},
		schema.AccessControlAddACELog:       {"AddACELog", typeLogSelect},
		schema.AccessControlRemoveACELog:    {"RemoveACELog", typeLogSelect},
		schema.AccessControlGetACLLog:       {"GetACLLog", typeLogSelect},
		schema.AccessControlDeleteMethodLog: {"DeleteMethodLog", typeLogSelect},
		schema.AccessControlLogTo:           {"LogTo", typeObjectRef},
	}
	aceColumns = []column{ // Ref: Core Spec §5.3.2.9, Table 177
		schema.ACEUID:         {"UID", typeUID},
		schema.ACEName:        {"Name", typeName},
		schema.ACECommonName:  {"CommonName", typeName},
		schema.ACEBooleanExpr: {"BooleanExpr", typeACElement},
		schema.ACEColumns:     {"Columns", typeACEColumns},
	}
	authorityColumns = []column{ // Ref: Core Spec §5.3.2.10, Table 178
		schema.AuthorityUID:                {"UID", typeUID},
		schema.AuthorityName:               {"Name", typeName},
		schema.AuthorityCommonName:         {"CommonName", typeName},
		schema.AuthorityIsClass:            {"IsClass", typeBoolean},
		schema.AuthorityClass:              {"Class", typeObjectRef},
		schema.AuthorityEnabled:            {"Enabled", typeBoolean},
		schema.AuthoritySecure:             {"Secure", typeMessaging},
		schema.AuthorityHashAndSign:        {"HashAndSign", typeHashProtocol},
		schema.AuthorityPresentCertificate: {"PresentCertificate", typeBoolean},
		schema.AuthorityOperation:          {"Operation", typeAuthMethod},
		schema.AuthorityCredential:         {"Credential", typeObjectRef},
		schema.AuthorityResponseSign:       {"ResponseSign", typeObjectRef},
		schema.AuthorityResponseExch:       {"ResponseExch", typeObjectRef},
		schema.AuthorityClockStart:         {"ClockStart", typeDate},
		schema.AuthorityClockEnd:           {"ClockEnd", typeDate},
		schema.AuthorityLimit:              {"Limit", typeUinteger4},
		schema.AuthorityUses:               {"Uses", typeUinteger4},
		schema.AuthorityLog:                {"Log", typeLogSelect},
		schema.AuthorityLogTo:              {"LogTo", typeObjectRef},
	}
	cPINColumns = []column{ // Ref: Core Spec §5.3.2.12, Table 181
		schema.CPINUID:         {"UID", typeUID},
		schema.CPINName:        {"Name", typeName},
		schema.CPINCommonName:  {"CommonName", typeName},
		schema.CPINPIN:         {"PIN", typePassword},
		schema.CPINCharSet:     {"CharSet", typeObjectRef},
		schema.CPINTryLimit:    {"TryLimit", typeUinteger4},
		schema.CPINTries:       {"Tries", typeUinteger4},
		schema.CPINPersistence: {"Persistence", typeBoolean},
	}
)

// The columns of the tables of the Admin template, which only the Admin
// SP has, as the Core Spec and Pyrite describe them.
var (
	// tperInfoColumns are those of the TPerInfo table, with the column
	// that Pyrite adds to enable TPER_RESET.
	tperInfoColumns = []column{ // Ref: Core Spec §5.4.2.1, Table 211; Pyrite SSC v2.01 §4.2.3.1, Table 24
		schema.TPerInfoUID:                     {"UID", typeUID},
		schema.TPerInfoBytes:                   {"Bytes", typeUinteger8},
		schema.TPerInfoGUDID:                   {"GUDID", typeBytes12},
		schema.TPerInfoGeneration:              {"Generation", typeUinteger4},
		schema.TPerInfoFirmwareVersion:         {"FirmwareVersion", typeUinteger4},
		schema.TPerInfoProtocolVersion:         {"ProtocolVersion", typeUinteger4},
		schema.TPerInfoSpaceForIssuance:        {"SpaceForIssuance", typeUinteger8},
		schema.TPerInfoSSC:                     {"SSC", typeSSC},
		schema.TPerInfoProgrammaticResetEnable: {"ProgrammaticResetEnable", typeBoolean},
	}
	templateColumns = []column{ // Ref: Core Spec "SPs on the TPer Group - Template", Table 214
		schema.TemplateUID:            {"UID", typeUID},
		schema.TemplateName:           {"Name", typeName},
		schema.TemplateRevisionNumber: {"RevisionNumber", typeUinteger4},
		schema.TemplateInstances:      {"Instances", typeUinteger2},
		schema.TemplateMaxInstances:   {"MaxInstances", typeUinteger2},
	}
	spColumns = []column{ // Ref: Core Spec §5.4.2.4, Table 215
		schema.SPUID:            {"UID", typeUID},
		schema.SPName:           {"Name", typeName},
		schema.SPORG:            {"ORG", typeObjectRef},
		schema.SPEffectiveAuth:  {"EffectiveAuth", bytesType{0, 32}},
		schema.SPDateofIssue:    {"DateofIssue", typeDate},
		schema.SPBytes:          {"Bytes", typeUinteger8},
		schema.SPLifeCycleState: {"LifeCycleState", typeLifeCycle},
		schema.SPFrozen:         {"Frozen", typeBoolean},
	}
	// dataRemovalMechanismColumns are those of the table that Pyrite adds
	// to the Admin SP.
	dataRemovalMechanismColumns = []column{ // Ref: Pyrite SSC v2.01 §4.2.6.1, Table 30
		schema.DataRemovalMechanismUID:                        {"UID", typeUID},
		schema.DataRemovalMechanismActiveDataRemovalMechanism: {"ActiveDataRemovalMechanism", typeDataRemoval},
	}
)

// boolean returns the value of a cell of the boolean type.
//
// Ref: Core Spec §5.1.3.10, Table 59.
func boolean(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// ref returns the value of a cell that references a table or an object:
// its UID.
//
// Ref: Core Spec §5.1.4.2.18 "uidref".
func ref[T ~[8]byte](id T) []byte {
	return slices.Clone(id[:])
}

// null returns the NULL UID, the value of a reference to no object.
//
// Ref: Core Spec §3.2.5.3.
func null() []byte {
	return make([]byte, 8)
}

// authorityTerm returns an element of the Boolean expression of an ACE
// that is True if an authority is authenticated: a value of the
// ACE_expression type with the Authority_object_ref option.
//
// Ref: Core Spec §5.1.2 c; §5.1.3.3; §5.3.4.3.2, Table 210.
func authorityTerm(a uid.AuthorityObjectUID) named {
	name := uid.TypeAuthorityObjectRef.HalfUID()
	return named{name: name[:], value: ref(a)}
}

// operatorTerm returns an element of the Boolean expression of an ACE
// that applies an operator to the terms before it: a value of the
// ACE_expression type with the boolean_ACE option.
//
// Ref: Core Spec §5.1.2 c; §5.1.3.3; §5.3.4.3.2, Table 210.
func operatorTerm(op schema.BooleanACE) named {
	name := uid.TypeBooleanACE.HalfUID()
	return named{name: name[:], value: uint64(op)}
}

// columnSet returns a value of the ACE_columns type: the columns to which
// an ACE applies, or all columns if there are none.
//
// Ref: Core Spec §5.1.3.2; §5.3.2.9.5.
func columnSet(columns ...uint64) list {
	l := list{}
	for _, c := range columns {
		l = append(l, c)
	}
	return l
}

// templateVersion is the version of the Base and Admin templates that
// the SPTemplates table records.
var templateVersion = []byte{0x00, 0x00, 0x00, 0x02} // Ref: Core Spec §5.3.2.2.4; Pyrite SSC v2.01 §4.2.1.2, Table 17

// newAdminSP returns the Admin SP of a Pyrite TPer in its Original
// Factory State.
//
// Parameters:
//   - p: the profile of the drive, which holds the values that Pyrite
//     leaves to the vendor.
//
// The SP has the tables that Pyrite requires, preconfigured as Pyrite
// shows them. Cells that Pyrite leaves undefined, (N), hold no value, and
// so do the Name cells of the two ACEs whose names in Pyrite exceed the
// 32 bytes of the name type. The SP leaves out the objects that Pyrite
// makes optional: the Admin1 to AdminXX authorities, their credentials and
// the ACEs that only they use. Activate and Revert, and the ACE and the
// AccessControl rows that only they need, arrive with those methods.
//
// Ref: Pyrite SSC v2.01 §1.7, Table 2; §4.2, Tables 16 to 31; Core Spec
// §5.1.3.60.
func newAdminSP(p Profile) *securityProvider {
	sp := &securityProvider{uid: uid.AdminSP, access: map[association]accessControl{}}

	spInfo := newObjectTable(uid.Base_SPInfoTable, "SPInfo", spInfoColumns)
	spInfo.add(uid.Base_SPInfoObj, map[int]any{ // Ref: Pyrite SSC v2.01 §4.2.1.1, Table 16
		schema.SPInfoUID:     ref(uid.Base_SPInfoObj),
		schema.SPInfoSPID:    ref(uid.AdminSP),
		schema.SPInfoName:    []byte("Admin"),
		schema.SPInfoEnabled: boolean(true),
	})

	spTemplates := newObjectTable(uid.Base_SPTemplatesTable, "SPTemplates", spTemplatesColumns)
	for i, tmpl := range []struct { // Ref: Pyrite SSC v2.01 §4.2.1.2, Table 17
		id   uid.RowUID
		name string
	}{
		{uid.Admin_TemplateBaseObj, "Base"},
		{uid.Admin_TemplateAdminObj, "Admin"},
	} {
		id := uid.Base_SPTemplatesTable.Row([4]byte{0x00, 0x00, 0x00, byte(i + 1)})
		spTemplates.add(id, map[int]any{
			schema.SPTemplatesUID:        ref(id),
			schema.SPTemplatesTemplateID: ref(tmpl.id),
			schema.SPTemplatesName:       []byte(tmpl.name),
			schema.SPTemplatesVersion:    slices.Clone(templateVersion),
		})
	}

	methodIDs := newObjectTable(uid.Base_MethodIDTable, "MethodID", methodIDColumns)
	for _, m := range []struct { // Ref: Pyrite SSC v2.01 §4.2.1.4, Table 19
		id   uid.MethodID
		name string
	}{
		{uid.OpalNext, "Next"},
		{uid.OpalGetACL, "GetACL"},
		{uid.OpalGet, "Get"},
		{uid.OpalSet, "Set"},
		{uid.OpalAuthenticate, "Authenticate"},
		{uid.OpalRandom, "Random"},
	} {
		methodIDs.add(uid.RowUID(m.id), map[int]any{
			schema.MethodIDUID:  ref(m.id),
			schema.MethodIDName: []byte(m.name),
		})
	}

	accessControl := newObjectTable(uid.Base_AccessControlTable, "AccessControl", accessControlColumns)

	aces := newObjectTable(uid.Base_ACETable, "ACE", aceColumns)
	adminsOrSID := func() list {
		return list{authorityTerm(uid.AuthorityAdmins), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEOr)}
	}
	for _, ace := range []struct { // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21
		id      uid.RowUID
		name    string
		expr    list
		columns list
	}{
		{uid.ACE_Anybody, "ACE_Anybody", list{authorityTerm(uid.AuthorityAnybody)}, columnSet()},
		{uid.ACE_C_PIN_SID_Get_NOPIN, "ACE_C_PIN_SID_Get_NOPIN", adminsOrSID(),
			columnSet(schema.CPINUID, schema.CPINCharSet, schema.CPINTryLimit, schema.CPINTries, schema.CPINPersistence)},
		{uid.ACE_C_PIN_SID_Set_PIN, "ACE_C_PIN_SID_Set_PIN", list{authorityTerm(uid.AuthoritySID)}, columnSet(schema.CPINPIN)},
		{uid.ACE_C_PIN_MSID_Get_PIN, "ACE_C_PIN_MSID_Get_PIN", list{authorityTerm(uid.AuthorityAnybody)},
			columnSet(schema.CPINUID, schema.CPINPIN)},
		{uid.ACE_TPerInfo_Set_ProgrammaticResetEnable, "ACE_TPerInfo_Set_ProgrammaticResetEnable",
			list{authorityTerm(uid.AuthoritySID)}, columnSet(schema.TPerInfoProgrammaticResetEnable)},
		{uid.ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism, "ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism",
			adminsOrSID(), columnSet(schema.DataRemovalMechanismActiveDataRemovalMechanism)},
	} {
		cells := map[int]any{
			schema.ACEUID:         ref(ace.id),
			schema.ACEBooleanExpr: ace.expr,
			schema.ACEColumns:     ace.columns,
		}
		// Two of the names that Pyrite prints exceed the 32 bytes of the
		// name type. The column is (N) in Pyrite, so their cells hold no
		// value rather than a name that the type does not allow.
		if name := []byte(ace.name); typeName.check(name) {
			cells[schema.ACEName] = name
		}
		aces.add(ace.id, cells)
	}

	authorities := newObjectTable(uid.AuthorityTable, "Authority", authorityColumns)
	for _, a := range []struct { // Ref: Pyrite SSC v2.01 §4.2.1.7, Table 22
		id         uid.AuthorityObjectUID
		name       string
		isClass    bool
		operation  schema.AuthMethod
		credential []byte
	}{
		{uid.AuthorityAnybody, "Anybody", false, schema.AuthMethodNone, null()},
		{uid.AuthorityAdmins, "Admins", true, schema.AuthMethodNone, null()},
		{uid.AuthoritySID, "SID", false, schema.AuthMethodPassword, ref(uid.Admin_C_PIN_SIDRow)},
	} {
		authorities.add(uid.RowUID(a.id), map[int]any{
			schema.AuthorityUID:                ref(a.id),
			schema.AuthorityName:               []byte(a.name),
			schema.AuthorityIsClass:            boolean(a.isClass),
			schema.AuthorityClass:              null(),
			schema.AuthorityEnabled:            boolean(true),
			schema.AuthoritySecure:             uint64(schema.MessagingTypeNone),
			schema.AuthorityHashAndSign:        uint64(schema.HashProtocolNone),
			schema.AuthorityPresentCertificate: boolean(false),
			schema.AuthorityOperation:          uint64(a.operation),
			schema.AuthorityCredential:         a.credential,
			schema.AuthorityResponseSign:       null(),
			schema.AuthorityResponseExch:       null(),
		})
	}

	// C_PIN_SID starts with the MSID as its PIN (Pyrite SSC §4.2.1.8).
	cPINs := newObjectTable(uid.Admin_C_PINTable, "C_PIN", cPINColumns)
	cPINs.add(uid.Admin_C_PIN_SIDRow, map[int]any{ // Ref: Pyrite SSC v2.01 §4.2.1.8, Table 23 "C_PIN_SID"
		schema.CPINUID:         ref(uid.Admin_C_PIN_SIDRow),
		schema.CPINName:        []byte("C_PIN_SID"),
		schema.CPINPIN:         slices.Clone(p.MSID),
		schema.CPINCharSet:     null(),
		schema.CPINTryLimit:    uint64(p.SIDTryLimit),
		schema.CPINTries:       uint64(0),
		schema.CPINPersistence: boolean(false),
	})
	cPINs.add(uid.Admin_C_PIN_MSIDRow, map[int]any{ // Ref: Pyrite SSC v2.01 §4.2.1.8, Table 23 "C_PIN_MSID"
		schema.CPINUID:  ref(uid.Admin_C_PIN_MSIDRow),
		schema.CPINName: []byte("C_PIN_MSID"),
		schema.CPINPIN:  slices.Clone(p.MSID),
	})

	tperInfo := newObjectTable(uid.Admin_TPerInfoTable, "TPerInfo", tperInfoColumns)
	tperInfo.add(uid.Admin_TPerInfoObj, map[int]any{ // Ref: Pyrite SSC v2.01 §4.2.3.1, Table 25
		schema.TPerInfoUID:                     ref(uid.Admin_TPerInfoObj),
		schema.TPerInfoGUDID:                   slices.Clone(p.GUDID[:]),
		schema.TPerInfoProtocolVersion:         uint64(1),
		schema.TPerInfoSSC:                     list{[]byte("Pyrite")},
		schema.TPerInfoProgrammaticResetEnable: boolean(false),
	})

	// The Base template counts the Admin SP and the Locking SP, which is
	// counted even while it is Manufactured-Inactive (Pyrite SSC
	// §5.2.2.1); no other SP can be issued.
	templates := newObjectTable(uid.Admin_TemplateTable, "Template", templateColumns)
	for _, tmpl := range []struct { // Ref: Pyrite SSC v2.01 §4.2.3.2, Table 26
		id                      uid.RowUID
		name                    string
		instances, maxInstances uint64
	}{
		{uid.Admin_TemplateBaseObj, "Base", 2, 2},
		{uid.Admin_TemplateAdminObj, "Admin", 1, 1},
		{uid.Admin_TemplateLockingObj, "Locking", 1, 1},
	} {
		templates.add(tmpl.id, map[int]any{
			schema.TemplateUID:            ref(tmpl.id),
			schema.TemplateName:           []byte(tmpl.name),
			schema.TemplateRevisionNumber: uint64(1),
			schema.TemplateInstances:      tmpl.instances,
			schema.TemplateMaxInstances:   tmpl.maxInstances,
		})
	}

	sps := newObjectTable(uid.Admin_SPTable, "SP", spColumns)
	for _, s := range []struct { // Ref: Pyrite SSC v2.01 §4.2.3.3, Table 27
		id    uid.SPID
		name  string
		state schema.LifeCycleState
	}{
		{uid.AdminSP, "Admin", schema.LifeCycleStateManufactured},
		{uid.LockingSP, "Locking", schema.LifeCycleStateManufacturedInactive},
	} {
		sps.add(uid.RowUID(s.id), map[int]any{
			schema.SPUID:            ref(s.id),
			schema.SPName:           []byte(s.name),
			schema.SPLifeCycleState: uint64(s.state),
			schema.SPFrozen:         boolean(false),
		})
	}

	// The mechanism of the Original Factory State is the profile's first,
	// as Pyrite requires one that the TPer supports (§4.2.6.1.2).
	dataRemoval := newObjectTable(uid.Admin_DataRemovalMechanismTable, "DataRemovalMechanism", dataRemovalMechanismColumns)
	dataRemoval.add(uid.Admin_DataRemovalMechanismObj, map[int]any{ // Ref: Pyrite SSC v2.01 §4.2.7.1, Table 31
		schema.DataRemovalMechanismUID:                        ref(uid.Admin_DataRemovalMechanismObj),
		schema.DataRemovalMechanismActiveDataRemovalMechanism: uint64(bits.TrailingZeros8(uint8(p.DataRemovalMechanisms))),
	})

	tables := []*table{spInfo, spTemplates, methodIDs, accessControl, aces, authorities, cPINs, tperInfo, templates, sps, dataRemoval}
	for _, t := range tables {
		sp.addTable(t)
	}
	sp.addTable(tableTable(tables))
	sp.allowAdminSP()
	return sp
}

// allowAdminSP fills the AccessControl table of the Admin SP.
//
// The rows are those of Pyrite SSC Table 20, without the rows of the
// objects that the TPer leaves out and of Activate and Revert. Its rows
// for every object of a table, which Pyrite writes as "TT TT TT TT", are
// one row per object. Methods without a row fail with NOT_AUTHORIZED:
// among them Get and Next on the AccessControl table, which Pyrite
// leaves undefined, so that the ACLs are readable only with GetACL.
//
// Ref: Core Spec §5.3.2.7; §5.3.4.3; Pyrite SSC v2.01 §4.2.1.5, Table 20.
func (sp *securityProvider) allowAdminSP() {
	for _, id := range []uid.TableUID{
		uid.Base_TableTable,
		uid.Base_SPTemplatesTable,
		uid.Base_MethodIDTable,
		uid.Base_ACETable,
		uid.AuthorityTable,
		uid.Admin_TemplateTable,
		uid.Admin_SPTable,
	} {
		t := sp.table(id)
		sp.allow(t.uid, uid.OpalNext, uid.ACE_Anybody)
		for _, r := range t.rows {
			sp.allow(r.uid, uid.OpalGet, uid.ACE_Anybody)
		}
	}
	sp.allow(uid.Base_SPInfoObj, uid.OpalGet, uid.ACE_Anybody)
	sp.allow(uid.Admin_C_PINTable, uid.OpalNext, uid.ACE_Anybody)
	sp.allow(uid.Admin_C_PIN_SIDRow, uid.OpalGet, uid.ACE_C_PIN_SID_Get_NOPIN)
	sp.allow(uid.Admin_C_PIN_SIDRow, uid.OpalSet, uid.ACE_C_PIN_SID_Set_PIN)
	sp.allow(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, uid.ACE_C_PIN_MSID_Get_PIN)
	sp.allow(uid.Admin_TPerInfoObj, uid.OpalGet, uid.ACE_Anybody)
	sp.allow(uid.Admin_TPerInfoObj, uid.OpalSet, uid.ACE_TPerInfo_Set_ProgrammaticResetEnable)
	sp.allow(uid.InvokeIDThisSP, uid.OpalAuthenticate, uid.ACE_Anybody)
	sp.allow(uid.InvokeIDThisSP, uid.OpalRandom, uid.ACE_Anybody)
	sp.allow(uid.Admin_DataRemovalMechanismObj, uid.OpalGet, uid.ACE_Anybody)
	sp.allow(uid.Admin_DataRemovalMechanismObj, uid.OpalSet, uid.ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism)
}
