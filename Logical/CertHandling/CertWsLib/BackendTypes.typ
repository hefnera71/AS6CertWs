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
	END_STRUCT;
END_TYPE
