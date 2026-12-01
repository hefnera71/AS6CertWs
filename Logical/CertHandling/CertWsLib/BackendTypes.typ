TYPE
	CertArCertFbType : STRUCT
		ImportOwn : ArCertImportOwn; (*Own-certificate import instance*)
		ExportOwn : ArCertExportOwn; (*Own-certificate export instance*)
		DeleteOwn : ArCertDeleteOwn; (*Own-certificate delete instance*)
		ImportTrusted : ArCertImportThirdParty; (*Third-party-certificate import instance*)
		ExportTrusted : ArCertExportThirdParty; (*Third-party-certificate export instance*)
		DeleteTrusted : ArCertDeleteThirdParty; (*Third-party-certificate delete instance*)
		ImportKey : ArCertImportPrivateKey; (*Private-key import instance*)
		ExportKey : ArCertExportPrivateKey; (*Private-key export instance*)
		DeleteKey : ArCertDeletePrivateKey; (*Private-key delete instance*)
		ImportCrl : ArCertImportCRL; (*CRL import instance*)
		ExportCrl : ArCertExportCRL; (*CRL export instance*)
		DeleteCrl : ArCertDeleteCRL; (*CRL delete instance*)
		Generate : ArCertGenerateX; (*Self-signed generation instance*)
		OwnDetails : ArCertGetOwnDetails; (*Own-certificate detail instance*)
		TrustedDetails : ArCertGetThirdPartyDetails; (*Third-party-certificate detail instance*)
		CrlDetails : ArCertGetCRLDetails; (*CRL detail instance*)
		CsrCreate : ArCertCsrCreate; (*CSR creation instance*)
		CsrExport : ArCertCsrExport; (*CSR export instance*)
		CsrDetails : ArCertCsrGetDetails; (*CSR detail instance*)
		CsrDelete : ArCertCsrDelete; (*CSR delete instance*)
	END_STRUCT;

	CertInternalType : STRUCT
		State : CertStateEnum; (*Internal execution state*)
		ActiveOperation : CertOperationEnum; (*Immutable active operation*)
		Phase : USINT; (*Composite operation call index*)
		Parameters : CertParametersType; (*Immutable request parameter snapshot*)
		Finished : BOOL; (*Current scan detected successful completion*)
		Failed : BOOL; (*Current scan detected failed completion*)
		StatusID : DINT; (*Current scan ArCert or AsARCfg error*)
		Fb : CertArCertFbType; (*Asynchronous ArCert function-block instances*)
		CfgGetHostNameIf_0 : CfgGetHostNameIf; (*Interface hostname reader*)
		CfgGetIPAddr_0 : CfgGetIPAddr; (*Interface IPv4 address reader*)
		Network : CertNetworkInfoType; (*Network result published only after both reads succeed*)
		SslBackend : CertWsSslBackend; (*Embedded asynchronous ArSsl executor for operations 80..84*)
	END_STRUCT;

	CertSslStepEnum :
	(
		CERTSSL_STEP_IDLE := 0, (*Wait for Execute*)
		CERTSSL_STEP_LIST := 10, (*Read SSL-configuration details by increasing index*)
		CERTSSL_STEP_DETAILS := 20, (*Read SSL-configuration details by name or index*)
		CERTSSL_STEP_TRUSTED := 21, (*Read trusted-certificate names by index*)
		CERTSSL_STEP_CRL := 22, (*Read CRL names by index*)
		CERTSSL_STEP_CIPHER := 23, (*Read cipher suites by index*)
		CERTSSL_STEP_MERGE := 24, (*Merge modify parameters with the existing configuration*)
		CERTSSL_STEP_CLEAN_TEMP := 30, (*Remove a stale validation configuration*)
		CERTSSL_STEP_CREATE_TEMP := 31, (*Validate the new settings with a temporary configuration*)
		CERTSSL_STEP_DELETE_TEMP := 32, (*Remove the temporary validation configuration*)
		CERTSSL_STEP_DELETE := 40, (*Delete the target configuration*)
		CERTSSL_STEP_CREATE := 50, (*Create the target configuration*)
		CERTSSL_STEP_DONE := 90, (*Operation completed successfully*)
		CERTSSL_STEP_ERROR := 91 (*Operation failed*)
	);

	CertSslFbType : STRUCT
		CreateCfg : ArSslCreateCfg; (*SSL-configuration create instance*)
		DeleteCfg : ArSslDeleteCfg; (*SSL-configuration delete instance*)
		GetCfgDetails : ArSslGetCfgDetails; (*SSL-configuration detail instance*)
		GetCertificate : ArSslGetCertificate; (*Trusted-certificate reader instance*)
		GetCrl : ArSslGetCRL; (*CRL reader instance*)
		GetCipher : ArSslGetCipher; (*Cipher reader instance*)
	END_STRUCT;

	CertSslInternalType : STRUCT
		Step : CertSslStepEnum; (*Internal sequence step*)
		Operation : CertOperationEnum; (*Active SSL operation*)
		Index : UDINT; (*Current list or detail index*)
		Count : UDINT; (*Entries to read in the current index loop*)
		Configuration : ArSslCfgType; (*Configuration passed to ArSslCreateCfg*)
		TrustedList : ARRAY[0..15] OF STRING[255]; (*Trusted-certificate names for ArSslCreateCfg*)
		TrustedCount : UDINT; (*Valid entries in TrustedList*)
		CrlList : ARRAY[0..15] OF STRING[255]; (*CRL names for ArSslCreateCfg*)
		CrlCount : UDINT; (*Valid entries in CrlList*)
		Fb : CertSslFbType; (*Asynchronous ArSsl function-block instances*)
	END_STRUCT;
END_TYPE
