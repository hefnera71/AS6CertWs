FUNCTION_BLOCK CertWsBackend

	R_TRIG_execute.CLK := CertCommand.Execute;
	R_TRIG_execute();

	IF CertCommand.Acknowledge THEN
		CertCommand.Acknowledge := FALSE;
		IF (CertStatus.State = CERT_STATE_DONE) OR (CertStatus.State = CERT_STATE_ERROR) OR (CertStatus.State = CERT_STATE_REJECTED) THEN
			CertStatus.State := CERT_STATE_IDLE;
			CertStatus.Operation := CERT_OP_NONE;
			CertStatus.StatusID := 0;
			CertStatus.Reason := '';
			CertStatus.DataSize := 0;
			CertStatus.NeededDataSize := 0;
			brsmemset(ADR(CertStatus.CertificateDetails), 0, SIZEOF(CertStatus.CertificateDetails));
			brsmemset(ADR(CertStatus.CrlDetails), 0, SIZEOF(CertStatus.CrlDetails));
			brsmemset(ADR(CertStatus.CsrDetails), 0, SIZEOF(CertStatus.CsrDetails));
			brsmemset(ADR(CertStatus.Network), 0, SIZEOF(CertStatus.Network));
			brsmemset(ADR(CertStatus.Ssl), 0, SIZEOF(CertStatus.Ssl));
		END_IF;
	END_IF;

	Internal.Finished := FALSE;
	Internal.Failed := FALSE;
	Internal.StatusID := 0;

	CASE Internal.State OF
		CERT_STATE_IDLE:
			IF R_TRIG_execute.Q THEN
				CertStatus.Reason := '';
				IF Internal.State <> CERT_STATE_IDLE THEN
					CertStatus.Reason := 'Another operation is active';
					CertStatus.State := CERT_STATE_REJECTED;
					RETURN;
				END_IF;
				CASE CertCommand.Operation OF
					CERT_OP_GET_NETWORK_INFO:
						IF CertParameters.EthIfName = '' THEN
							CertStatus.Reason := 'EthIfName is required';
						END_IF;
					CERT_OP_GENERATE_SELF_SIGNED, CERT_OP_REPLACE_SELF_SIGNED:
						IF (CertParameters.Name = '') OR (CertParameters.PrivateKeyName = '') THEN
							CertStatus.Reason := 'Certificate and private-key names are required';
						ELSIF brsstrlen(ADR(CertParameters.CountryCode)) <> 2 THEN
							CertStatus.Reason := 'CountryCode must contain exactly two characters';
						ELSIF CertParameters.ValidTimeSeconds = 0 THEN
							CertStatus.Reason := 'ValidTimeSeconds must be greater than zero';
						ELSIF (CertParameters.KeySize < arCERT_KEY_SIZE_1024_BITS) OR (CertParameters.KeySize > arCERT_KEY_SIZE_4096_BITS) THEN
							CertStatus.Reason := 'KeySize must select 1024, 2048 or 4096 bits';
						END_IF;
					CERT_OP_CREATE_CSR:
						IF (CertParameters.Name = '') OR (CertParameters.PrivateKeyName = '') THEN
							CertStatus.Reason := 'CSR and private-key names are required';
						ELSIF brsstrlen(ADR(CertParameters.CountryCode)) <> 2 THEN
							CertStatus.Reason := 'CountryCode must contain exactly two characters';
						ELSIF (CertParameters.CsrKeySize < arCERT_SECURE_KEY_SIZE_2048_BITS) OR (CertParameters.CsrKeySize > arCERT_SECURE_KEY_SIZE_4096_BITS) THEN
							CertStatus.Reason := 'CsrKeySize must select 2048 or 4096 bits';
						END_IF;
					CERT_OP_IMPORT_OWN, CERT_OP_IMPORT_TRUSTED, CERT_OP_IMPORT_CRL:
						IF CertParameters.Name = '' THEN
							CertStatus.Reason := 'Name is required';
						ELSIF (CertParameters.InputSize = 0) OR (CertParameters.InputSize > SIZEOF(CertData.Input)) THEN
							CertStatus.Reason := 'InputSize must be between 1 and the Input capacity';
						END_IF;
					CERT_OP_IMPORT_PRIVATE_KEY:
						IF CertParameters.PrivateKeyName = '' THEN
							CertStatus.Reason := 'PrivateKeyName is required';
						ELSIF (CertParameters.PrivateKeyInputSize = 0) OR (CertParameters.PrivateKeyInputSize > SIZEOF(CertData.PrivateKeyInput)) THEN
							CertStatus.Reason := 'PrivateKeyInputSize must be between 1 and the key-buffer capacity';
						END_IF;
					CERT_OP_IMPORT_IDENTITY:
						IF (CertParameters.Name = '') OR (CertParameters.PrivateKeyName = '') THEN
							CertStatus.Reason := 'Certificate and private-key names are required';
						ELSIF (CertParameters.InputSize = 0) OR (CertParameters.InputSize > SIZEOF(CertData.Input)) THEN
							CertStatus.Reason := 'InputSize must be between 1 and the Input capacity';
						ELSIF (CertParameters.PrivateKeyInputSize = 0) OR (CertParameters.PrivateKeyInputSize > SIZEOF(CertData.PrivateKeyInput)) THEN
							CertStatus.Reason := 'PrivateKeyInputSize must be between 1 and the key-buffer capacity';
						END_IF;
					CERT_OP_EXPORT_PRIVATE_KEY:
						IF CertParameters.PrivateKeyName = '' THEN
							CertStatus.Reason := 'PrivateKeyName is required';
						END_IF;
					CERT_OP_DELETE_PRIVATE_KEY:
						IF CertParameters.PrivateKeyName = '' THEN
							CertStatus.Reason := 'PrivateKeyName is required';
						END_IF;
					CERT_OP_DELETE_IDENTITY:
						IF (CertParameters.Name = '') OR (CertParameters.PrivateKeyName = '') THEN
							CertStatus.Reason := 'Certificate and private-key names are required';
						END_IF;
					CERT_OP_GET_OWN_DETAILS, CERT_OP_GET_TRUSTED_DETAILS,
					CERT_OP_GET_CRL_DETAILS, CERT_OP_GET_CSR_DETAILS,
					CERT_OP_SSL_LIST, CERT_OP_SSL_GET_DETAILS:
						(* An empty name deliberately selects the index-based lookup. *)
					CERT_OP_SSL_CREATE:
						IF CertParameters.Ssl.ConfigName = '' THEN
							CertStatus.Reason := 'SslConfigName is required';
						ELSIF (CertParameters.Ssl.OwnCertificate = '') OR (CertParameters.Ssl.PrivateKeyName = '') THEN
							CertStatus.Reason := 'Own certificate and private-key names are required';
						END_IF;
					CERT_OP_SSL_MODIFY, CERT_OP_SSL_DELETE:
						IF CertParameters.Ssl.ConfigName = '' THEN
							CertStatus.Reason := 'SslConfigName is required';
						END_IF;
					CERT_OP_EXPORT_OWN, CERT_OP_DELETE_OWN, CERT_OP_EXPORT_TRUSTED,
					CERT_OP_DELETE_TRUSTED, CERT_OP_EXPORT_CRL, CERT_OP_DELETE_CRL,
					CERT_OP_EXPORT_CSR, CERT_OP_DELETE_CSR:
						IF CertParameters.Name = '' THEN
							CertStatus.Reason := 'Name is required';
						END_IF;
					CERT_OP_NONE:
						CertStatus.Reason := 'No operation selected';
				ELSE
					CertStatus.Reason := 'Unsupported operation';
				END_CASE;
				CASE CertCommand.Operation OF
					CERT_OP_REPLACE_SELF_SIGNED, CERT_OP_DELETE_OWN, CERT_OP_DELETE_TRUSTED,
					CERT_OP_DELETE_PRIVATE_KEY, CERT_OP_DELETE_IDENTITY, CERT_OP_DELETE_CRL,
					CERT_OP_DELETE_CSR, CERT_OP_SSL_MODIFY, CERT_OP_SSL_DELETE:
						IF NOT CertParameters.AllowDelete THEN
							CertStatus.Reason := 'AllowDelete must be TRUE for this operation';
						END_IF;
				END_CASE;
				CASE CertCommand.Operation OF
					CERT_OP_SSL_CREATE, CERT_OP_SSL_MODIFY, CERT_OP_SSL_DELETE:
						IF CertParameters.Ssl.ConfigName = CERTWS_SSL_VALIDATION_NAME THEN
							CertStatus.Reason := 'SslConfigName is reserved for modify validation';
						ELSIF CertParameters.Ssl.SslVersion > 2 THEN
							CertStatus.Reason := 'SslVersion must be 0 (default), 1 (TLS 1.2) or 2 (TLS 1.3)';
						ELSIF (CertParameters.Ssl.TrustedCertificates <> '-')
							AND (CertWsSplitList(ADR(CertParameters.Ssl.TrustedCertificates), 0, CERTWS_SSL_MAX_LIST) < 0) THEN
							CertStatus.Reason := 'trustedCertificates must list at most 16 non-empty names of up to 255 bytes';
						ELSIF (CertParameters.Ssl.Crls <> '-')
							AND (CertWsSplitList(ADR(CertParameters.Ssl.Crls), 0, CERTWS_SSL_MAX_LIST) < 0) THEN
							CertStatus.Reason := 'crls must list at most 16 non-empty names of up to 255 bytes';
						ELSIF (CertCommand.Operation = CERT_OP_SSL_CREATE) AND (CertParameters.Ssl.Crls <> '') AND (CertParameters.Ssl.Crls <> '-')
							AND ((CertParameters.Ssl.TrustedCertificates = '') OR (CertParameters.Ssl.TrustedCertificates = '-')) THEN
							CertStatus.Reason := 'CRLs require at least one trusted certificate';
						END_IF;
				END_CASE;
				IF (CertCommand.Operation = CERT_OP_EXPORT_PRIVATE_KEY) AND NOT CertParameters.AllowPrivateKeyExport THEN
					CertStatus.Reason := 'AllowPrivateKeyExport must be TRUE for this operation';
				END_IF;
				IF CertStatus.Reason <> '' THEN
					CertStatus.State := CERT_STATE_REJECTED;
					CertStatus.Operation := CertCommand.Operation;
					CertStatus.StatusID := 0;
				END_IF;
				IF CertStatus.State = CERT_STATE_REJECTED THEN
					Internal.State := CERT_STATE_REJECTED;
				ELSE
					brsmemcpy(ADR(Internal.Parameters), ADR(CertParameters), SIZEOF(CertParameters));
					Internal.ActiveOperation := CertCommand.Operation;
					Internal.Phase := 0;
					brsmemset(ADR(Internal.Network), 0, SIZEOF(Internal.Network));
					Internal.State := CERT_STATE_PREPARE;
					CertStatus.State := CERT_STATE_BUSY;
					CertStatus.Operation := Internal.ActiveOperation;
					CertStatus.StatusID := 0;
					CertStatus.Reason := '';
					CertStatus.DataSize := 0;
					CertStatus.NeededDataSize := 0;
				END_IF;
			END_IF;

		CERT_STATE_PREPARE:
			Internal.Fb.ImportOwn.Execute := FALSE;
			Internal.Fb.ExportOwn.Execute := FALSE;
			Internal.Fb.DeleteOwn.Execute := FALSE;
			Internal.Fb.ImportTrusted.Execute := FALSE;
			Internal.Fb.ExportTrusted.Execute := FALSE;
			Internal.Fb.DeleteTrusted.Execute := FALSE;
			Internal.Fb.ImportKey.Execute := FALSE;
			Internal.Fb.ExportKey.Execute := FALSE;
			Internal.Fb.DeleteKey.Execute := FALSE;
			Internal.Fb.ImportCrl.Execute := FALSE;
			Internal.Fb.ExportCrl.Execute := FALSE;
			Internal.Fb.DeleteCrl.Execute := FALSE;
			Internal.Fb.Generate.Execute := FALSE;
			Internal.Fb.OwnDetails.Execute := FALSE;
			Internal.Fb.TrustedDetails.Execute := FALSE;
			Internal.Fb.CrlDetails.Execute := FALSE;
			Internal.Fb.CsrCreate.Execute := FALSE;
			Internal.Fb.CsrExport.Execute := FALSE;
			Internal.Fb.CsrDetails.Execute := FALSE;
			Internal.Fb.CsrDelete.Execute := FALSE;
			Internal.SslBackend.Execute := FALSE;
			Internal.Fb.ImportOwn.Name := Internal.Parameters.Name;
			Internal.Fb.ImportOwn.Data := ADR(CertData.Input);
			Internal.Fb.ImportOwn.DataSize := Internal.Parameters.InputSize;
			Internal.Fb.ExportOwn.Name := Internal.Parameters.Name;
			Internal.Fb.ExportOwn.Data := ADR(CertData.Output);
			Internal.Fb.ExportOwn.DataSize := SIZEOF(CertData.Output);
			Internal.Fb.DeleteOwn.Name := Internal.Parameters.Name;
			Internal.Fb.ImportTrusted.Name := Internal.Parameters.Name;
			Internal.Fb.ImportTrusted.Data := ADR(CertData.Input);
			Internal.Fb.ImportTrusted.DataSize := Internal.Parameters.InputSize;
			Internal.Fb.ExportTrusted.Name := Internal.Parameters.Name;
			Internal.Fb.ExportTrusted.Data := ADR(CertData.Output);
			Internal.Fb.ExportTrusted.DataSize := SIZEOF(CertData.Output);
			Internal.Fb.DeleteTrusted.Name := Internal.Parameters.Name;
			Internal.Fb.ImportKey.Name := Internal.Parameters.PrivateKeyName;
			Internal.Fb.ImportKey.Data := ADR(CertData.PrivateKeyInput);
			Internal.Fb.ImportKey.DataSize := Internal.Parameters.PrivateKeyInputSize;
			Internal.Fb.ExportKey.Name := Internal.Parameters.PrivateKeyName;
			Internal.Fb.ExportKey.Data := ADR(CertData.Output);
			Internal.Fb.ExportKey.DataSize := SIZEOF(CertData.Output);
			Internal.Fb.DeleteKey.Name := Internal.Parameters.PrivateKeyName;
			Internal.Fb.ImportCrl.Name := Internal.Parameters.Name;
			Internal.Fb.ImportCrl.Data := ADR(CertData.Input);
			Internal.Fb.ImportCrl.DataSize := Internal.Parameters.InputSize;
			Internal.Fb.ExportCrl.Name := Internal.Parameters.Name;
			Internal.Fb.ExportCrl.Data := ADR(CertData.Output);
			Internal.Fb.ExportCrl.DataSize := SIZEOF(CertData.Output);
			Internal.Fb.DeleteCrl.Name := Internal.Parameters.Name;
			Internal.Fb.Generate.Name := Internal.Parameters.Name;
			Internal.Fb.Generate.PrivateKeyName := Internal.Parameters.PrivateKeyName;
			Internal.Fb.Generate.PrivateKeyPassword := Internal.Parameters.PrivateKeyPassword;
			Internal.Fb.Generate.KeySize := Internal.Parameters.KeySize;
			Internal.Fb.Generate.CountryCode := Internal.Parameters.CountryCode;
			Internal.Fb.Generate.StateProvince := Internal.Parameters.StateProvince;
			Internal.Fb.Generate.Locality := Internal.Parameters.Locality;
			Internal.Fb.Generate.Organization := Internal.Parameters.Organization;
			Internal.Fb.Generate.OrganizationUnit := Internal.Parameters.OrganizationUnit;
			Internal.Fb.Generate.ContactEmail := Internal.Parameters.ContactEmail;
			Internal.Fb.Generate.CommonName := Internal.Parameters.CommonName;
			Internal.Fb.Generate.ValidTimeSeconds := Internal.Parameters.ValidTimeSeconds;
			Internal.Fb.Generate.URI := Internal.Parameters.URI;
			Internal.Fb.Generate.DnsName := Internal.Parameters.DnsName;
			Internal.Fb.Generate.IP := Internal.Parameters.IP;
			Internal.Fb.OwnDetails.Name := Internal.Parameters.Name;
			Internal.Fb.OwnDetails.Index := Internal.Parameters.Index;
			Internal.Fb.TrustedDetails.Name := Internal.Parameters.Name;
			Internal.Fb.TrustedDetails.Index := Internal.Parameters.Index;
			Internal.Fb.CrlDetails.Name := Internal.Parameters.Name;
			Internal.Fb.CrlDetails.Index := Internal.Parameters.Index;
			Internal.Fb.CsrCreate.Name := Internal.Parameters.Name;
			Internal.Fb.CsrCreate.PrivateKeyName := Internal.Parameters.PrivateKeyName;
			Internal.Fb.CsrCreate.PrivateKeyPassword := Internal.Parameters.PrivateKeyPassword;
			Internal.Fb.CsrCreate.KeySize := Internal.Parameters.CsrKeySize;
			Internal.Fb.CsrCreate.CountryCode := Internal.Parameters.CountryCode;
			Internal.Fb.CsrCreate.StateProvince := Internal.Parameters.StateProvince;
			Internal.Fb.CsrCreate.Locality := Internal.Parameters.Locality;
			Internal.Fb.CsrCreate.Organization := Internal.Parameters.Organization;
			Internal.Fb.CsrCreate.OrganizationUnit := Internal.Parameters.OrganizationUnit;
			Internal.Fb.CsrCreate.ContactEmail := Internal.Parameters.ContactEmail;
			Internal.Fb.CsrCreate.CommonName := Internal.Parameters.CommonName;
			Internal.Fb.CsrCreate.URI := Internal.Parameters.URI;
			Internal.Fb.CsrCreate.DnsName := Internal.Parameters.DnsName;
			Internal.Fb.CsrCreate.IP := Internal.Parameters.IP;
			Internal.Fb.CsrExport.Name := Internal.Parameters.Name;
			Internal.Fb.CsrExport.Data := ADR(CertData.Output);
			Internal.Fb.CsrExport.DataSize := SIZEOF(CertData.Output);
			Internal.Fb.CsrDetails.Name := Internal.Parameters.Name;
			Internal.Fb.CsrDetails.Index := Internal.Parameters.Index;
			Internal.Fb.CsrDelete.Name := Internal.Parameters.Name;
			Internal.State := CERT_STATE_RUN;

		CERT_STATE_RUN:
			CertStatus.State := CERT_STATE_BUSY;
			CASE Internal.ActiveOperation OF
				CERT_OP_GET_NETWORK_INFO:
					CASE Internal.Phase OF
						0:
							IF Internal.CfgGetHostNameIf_0.status = ERR_OK THEN
								Internal.Phase := 1;
							ELSIF (Internal.CfgGetHostNameIf_0.status <> ERR_FUB_BUSY) AND (Internal.CfgGetHostNameIf_0.status <> ERR_FUB_ENABLE_FALSE) THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.CfgGetHostNameIf_0.status;
								CertStatus.Reason := 'Reading the interface hostname failed';
							END_IF;
						1:
							IF Internal.CfgGetIPAddr_0.status = ERR_OK THEN
								Internal.Network.EthIfName := Internal.Parameters.EthIfName;
								CertStatus.Network := Internal.Network;
								Internal.Finished := TRUE;
							ELSIF (Internal.CfgGetIPAddr_0.status <> ERR_FUB_BUSY) AND (Internal.CfgGetIPAddr_0.status <> ERR_FUB_ENABLE_FALSE) THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.CfgGetIPAddr_0.status;
								CertStatus.Reason := 'Reading the interface IPv4 address failed';
							END_IF;
					END_CASE;
				CERT_OP_SSL_LIST, CERT_OP_SSL_GET_DETAILS, CERT_OP_SSL_CREATE,
				CERT_OP_SSL_MODIFY, CERT_OP_SSL_DELETE:
					Internal.SslBackend.Execute := TRUE;
					IF Internal.SslBackend.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.SslBackend.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.SslBackend.StatusID;
						CertStatus.Reason := Internal.SslBackend.Reason;
					END_IF;
				CERT_OP_GENERATE_SELF_SIGNED:
					Internal.Fb.Generate.Execute := TRUE;
					IF Internal.Fb.Generate.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.Generate.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.Generate.StatusID;
					END_IF;
				CERT_OP_REPLACE_SELF_SIGNED:
					CASE Internal.Phase OF
						0:
							Internal.Fb.DeleteOwn.Execute := TRUE;
							IF Internal.Fb.DeleteOwn.Done THEN
								Internal.Phase := 1;
								Internal.State := CERT_STATE_PREPARE;
							ELSIF Internal.Fb.DeleteOwn.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.DeleteOwn.StatusID;
								CertStatus.Reason := 'Deleting the old own certificate failed';
							END_IF;
						1:
							Internal.Fb.DeleteKey.Execute := TRUE;
							IF Internal.Fb.DeleteKey.Done THEN
								Internal.Phase := 2;
								Internal.State := CERT_STATE_PREPARE;
							ELSIF Internal.Fb.DeleteKey.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.DeleteKey.StatusID;
								CertStatus.Reason := 'Deleting the old private key failed';
							END_IF;
						2:
							Internal.Fb.Generate.Execute := TRUE;
							IF Internal.Fb.Generate.Done THEN
								Internal.Finished := TRUE;
							ELSIF Internal.Fb.Generate.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.Generate.StatusID;
								CertStatus.Reason := 'The old identity was deleted; generation of its replacement failed';
							END_IF;
					END_CASE;
				CERT_OP_IMPORT_OWN:
					Internal.Fb.ImportOwn.Execute := TRUE;
					IF Internal.Fb.ImportOwn.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ImportOwn.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ImportOwn.StatusID;
					END_IF;
				CERT_OP_EXPORT_OWN:
					Internal.Fb.ExportOwn.Execute := TRUE;
					CertStatus.NeededDataSize := Internal.Fb.ExportOwn.NeededDataSize;
					IF Internal.Fb.ExportOwn.Done THEN
						CertStatus.DataSize := Internal.Fb.ExportOwn.NeededDataSize;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ExportOwn.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ExportOwn.StatusID;
					END_IF;
				CERT_OP_DELETE_OWN:
					Internal.Fb.DeleteOwn.Execute := TRUE;
					IF Internal.Fb.DeleteOwn.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.DeleteOwn.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.DeleteOwn.StatusID;
					END_IF;
				CERT_OP_IMPORT_TRUSTED:
					Internal.Fb.ImportTrusted.Execute := TRUE;
					IF Internal.Fb.ImportTrusted.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ImportTrusted.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ImportTrusted.StatusID;
					END_IF;
				CERT_OP_EXPORT_TRUSTED:
					Internal.Fb.ExportTrusted.Execute := TRUE;
					CertStatus.NeededDataSize := Internal.Fb.ExportTrusted.NeededDataSize;
					IF Internal.Fb.ExportTrusted.Done THEN
						CertStatus.DataSize := Internal.Fb.ExportTrusted.NeededDataSize;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ExportTrusted.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ExportTrusted.StatusID;
					END_IF;
				CERT_OP_DELETE_TRUSTED:
					Internal.Fb.DeleteTrusted.Execute := TRUE;
					IF Internal.Fb.DeleteTrusted.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.DeleteTrusted.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.DeleteTrusted.StatusID;
					END_IF;
				CERT_OP_IMPORT_PRIVATE_KEY:
					Internal.Fb.ImportKey.Execute := TRUE;
					IF Internal.Fb.ImportKey.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ImportKey.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ImportKey.StatusID;
					END_IF;
				CERT_OP_EXPORT_PRIVATE_KEY:
					Internal.Fb.ExportKey.Execute := TRUE;
					CertStatus.NeededDataSize := Internal.Fb.ExportKey.NeededDataSize;
					IF Internal.Fb.ExportKey.Done THEN
						CertStatus.DataSize := Internal.Fb.ExportKey.NeededDataSize;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ExportKey.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ExportKey.StatusID;
					END_IF;
				CERT_OP_DELETE_PRIVATE_KEY:
					Internal.Fb.DeleteKey.Execute := TRUE;
					IF Internal.Fb.DeleteKey.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.DeleteKey.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.DeleteKey.StatusID;
					END_IF;
				CERT_OP_IMPORT_IDENTITY:
					CASE Internal.Phase OF
						0:
							Internal.Fb.ImportOwn.Execute := TRUE;
							IF Internal.Fb.ImportOwn.Done THEN
								Internal.Phase := 1;
								Internal.State := CERT_STATE_PREPARE;
							ELSIF Internal.Fb.ImportOwn.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.ImportOwn.StatusID;
								CertStatus.Reason := 'Own-certificate import failed; private-key import was not started';
							END_IF;
						1:
							Internal.Fb.ImportKey.Execute := TRUE;
							IF Internal.Fb.ImportKey.Done THEN
								Internal.Finished := TRUE;
							ELSIF Internal.Fb.ImportKey.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.ImportKey.StatusID;
								CertStatus.Reason := 'The certificate was imported, but private-key import failed';
							END_IF;
					END_CASE;
				CERT_OP_DELETE_IDENTITY:
					CASE Internal.Phase OF
						0:
							Internal.Fb.DeleteOwn.Execute := TRUE;
							IF Internal.Fb.DeleteOwn.Done THEN
								Internal.Phase := 1;
								Internal.State := CERT_STATE_PREPARE;
							ELSIF Internal.Fb.DeleteOwn.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.DeleteOwn.StatusID;
								CertStatus.Reason := 'Own-certificate deletion failed; private-key deletion was not started';
							END_IF;
						1:
							Internal.Fb.DeleteKey.Execute := TRUE;
							IF Internal.Fb.DeleteKey.Done THEN
								Internal.Finished := TRUE;
							ELSIF Internal.Fb.DeleteKey.Error THEN
								Internal.Failed := TRUE;
								Internal.StatusID := Internal.Fb.DeleteKey.StatusID;
								CertStatus.Reason := 'The certificate was deleted, but private-key deletion failed';
							END_IF;
					END_CASE;
				CERT_OP_IMPORT_CRL:
					Internal.Fb.ImportCrl.Execute := TRUE;
					IF Internal.Fb.ImportCrl.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ImportCrl.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ImportCrl.StatusID;
					END_IF;
				CERT_OP_EXPORT_CRL:
					Internal.Fb.ExportCrl.Execute := TRUE;
					CertStatus.NeededDataSize := Internal.Fb.ExportCrl.NeededDataSize;
					IF Internal.Fb.ExportCrl.Done THEN
						CertStatus.DataSize := Internal.Fb.ExportCrl.NeededDataSize;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.ExportCrl.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.ExportCrl.StatusID;
					END_IF;
				CERT_OP_DELETE_CRL:
					Internal.Fb.DeleteCrl.Execute := TRUE;
					IF Internal.Fb.DeleteCrl.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.DeleteCrl.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.DeleteCrl.StatusID;
					END_IF;
				CERT_OP_CREATE_CSR:
					Internal.Fb.CsrCreate.Execute := TRUE;
					IF Internal.Fb.CsrCreate.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.CsrCreate.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.CsrCreate.StatusID;
					END_IF;
				CERT_OP_EXPORT_CSR:
					Internal.Fb.CsrExport.Execute := TRUE;
					CertStatus.NeededDataSize := Internal.Fb.CsrExport.NeededDataSize;
					IF Internal.Fb.CsrExport.Done THEN
						CertStatus.DataSize := Internal.Fb.CsrExport.NeededDataSize;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.CsrExport.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.CsrExport.StatusID;
					END_IF;
				CERT_OP_DELETE_CSR:
					Internal.Fb.CsrDelete.Execute := TRUE;
					IF Internal.Fb.CsrDelete.Done THEN
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.CsrDelete.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.CsrDelete.StatusID;
					END_IF;
				CERT_OP_GET_CSR_DETAILS:
					Internal.Fb.CsrDetails.Execute := TRUE;
					IF Internal.Fb.CsrDetails.Done THEN
						CertStatus.CsrDetails := Internal.Fb.CsrDetails.Details;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.CsrDetails.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.CsrDetails.StatusID;
					END_IF;
				CERT_OP_GET_OWN_DETAILS:
					Internal.Fb.OwnDetails.Execute := TRUE;
					IF Internal.Fb.OwnDetails.Done THEN
						CertStatus.CertificateDetails := Internal.Fb.OwnDetails.Details;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.OwnDetails.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.OwnDetails.StatusID;
					END_IF;
				CERT_OP_GET_TRUSTED_DETAILS:
					Internal.Fb.TrustedDetails.Execute := TRUE;
					IF Internal.Fb.TrustedDetails.Done THEN
						CertStatus.CertificateDetails := Internal.Fb.TrustedDetails.Details;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.TrustedDetails.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.TrustedDetails.StatusID;
					END_IF;
				CERT_OP_GET_CRL_DETAILS:
					Internal.Fb.CrlDetails.Execute := TRUE;
					IF Internal.Fb.CrlDetails.Done THEN
						CertStatus.CrlDetails := Internal.Fb.CrlDetails.Details;
						Internal.Finished := TRUE;
					ELSIF Internal.Fb.CrlDetails.Error THEN
						Internal.Failed := TRUE;
						Internal.StatusID := Internal.Fb.CrlDetails.StatusID;
					END_IF;
			END_CASE;
			IF Internal.Finished THEN
				Internal.Fb.ImportOwn.Execute := FALSE;
				Internal.Fb.ExportOwn.Execute := FALSE;
				Internal.Fb.DeleteOwn.Execute := FALSE;
				Internal.Fb.ImportTrusted.Execute := FALSE;
				Internal.Fb.ExportTrusted.Execute := FALSE;
				Internal.Fb.DeleteTrusted.Execute := FALSE;
				Internal.Fb.ImportKey.Execute := FALSE;
				Internal.Fb.ExportKey.Execute := FALSE;
				Internal.Fb.DeleteKey.Execute := FALSE;
				Internal.Fb.ImportCrl.Execute := FALSE;
				Internal.Fb.ExportCrl.Execute := FALSE;
				Internal.Fb.DeleteCrl.Execute := FALSE;
				Internal.Fb.Generate.Execute := FALSE;
				Internal.Fb.OwnDetails.Execute := FALSE;
				Internal.Fb.TrustedDetails.Execute := FALSE;
				Internal.Fb.CrlDetails.Execute := FALSE;
				Internal.Fb.CsrCreate.Execute := FALSE;
				Internal.Fb.CsrExport.Execute := FALSE;
				Internal.Fb.CsrDetails.Execute := FALSE;
				Internal.Fb.CsrDelete.Execute := FALSE;
				Internal.SslBackend.Execute := FALSE;
				CertStatus.State := CERT_STATE_DONE;
				CertStatus.StatusID := 0;
				Internal.State := CERT_STATE_DONE;
			ELSIF Internal.Failed THEN
				Internal.Fb.ImportOwn.Execute := FALSE;
				Internal.Fb.ExportOwn.Execute := FALSE;
				Internal.Fb.DeleteOwn.Execute := FALSE;
				Internal.Fb.ImportTrusted.Execute := FALSE;
				Internal.Fb.ExportTrusted.Execute := FALSE;
				Internal.Fb.DeleteTrusted.Execute := FALSE;
				Internal.Fb.ImportKey.Execute := FALSE;
				Internal.Fb.ExportKey.Execute := FALSE;
				Internal.Fb.DeleteKey.Execute := FALSE;
				Internal.Fb.ImportCrl.Execute := FALSE;
				Internal.Fb.ExportCrl.Execute := FALSE;
				Internal.Fb.DeleteCrl.Execute := FALSE;
				Internal.Fb.Generate.Execute := FALSE;
				Internal.Fb.OwnDetails.Execute := FALSE;
				Internal.Fb.TrustedDetails.Execute := FALSE;
				Internal.Fb.CrlDetails.Execute := FALSE;
				Internal.Fb.CsrCreate.Execute := FALSE;
				Internal.Fb.CsrExport.Execute := FALSE;
				Internal.Fb.CsrDetails.Execute := FALSE;
				Internal.Fb.CsrDelete.Execute := FALSE;
				Internal.SslBackend.Execute := FALSE;
				CertStatus.State := CERT_STATE_ERROR;
				CertStatus.StatusID := Internal.StatusID;
				Internal.State := CERT_STATE_ERROR;
			END_IF;

		CERT_STATE_DONE, CERT_STATE_ERROR, CERT_STATE_REJECTED:
			Internal.Fb.ImportOwn.Execute := FALSE;
			Internal.Fb.ExportOwn.Execute := FALSE;
			Internal.Fb.DeleteOwn.Execute := FALSE;
			Internal.Fb.ImportTrusted.Execute := FALSE;
			Internal.Fb.ExportTrusted.Execute := FALSE;
			Internal.Fb.DeleteTrusted.Execute := FALSE;
			Internal.Fb.ImportKey.Execute := FALSE;
			Internal.Fb.ExportKey.Execute := FALSE;
			Internal.Fb.DeleteKey.Execute := FALSE;
			Internal.Fb.ImportCrl.Execute := FALSE;
			Internal.Fb.ExportCrl.Execute := FALSE;
			Internal.Fb.DeleteCrl.Execute := FALSE;
			Internal.Fb.Generate.Execute := FALSE;
			Internal.Fb.OwnDetails.Execute := FALSE;
			Internal.Fb.TrustedDetails.Execute := FALSE;
			Internal.Fb.CrlDetails.Execute := FALSE;
			Internal.Fb.CsrCreate.Execute := FALSE;
			Internal.Fb.CsrExport.Execute := FALSE;
			Internal.Fb.CsrDetails.Execute := FALSE;
			Internal.Fb.CsrDelete.Execute := FALSE;
			Internal.SslBackend.Execute := FALSE;
			IF CertStatus.State = CERT_STATE_IDLE THEN
				Internal.State := CERT_STATE_IDLE;
			END_IF;
	END_CASE;

	CertStatus.Busy := (Internal.State = CERT_STATE_PREPARE) OR (Internal.State = CERT_STATE_RUN);
	Internal.CfgGetHostNameIf_0(
		enable := (Internal.State = CERT_STATE_RUN) AND (Internal.ActiveOperation = CERT_OP_GET_NETWORK_INFO) AND (Internal.Phase = 0),
		pDevice := ADR(Internal.Parameters.EthIfName),
		pHostName := ADR(Internal.Network.DnsName),
		Len := SIZEOF(Internal.Network.DnsName));
	Internal.CfgGetIPAddr_0(
		enable := (Internal.State = CERT_STATE_RUN) AND (Internal.ActiveOperation = CERT_OP_GET_NETWORK_INFO) AND (Internal.Phase = 1),
		pDevice := ADR(Internal.Parameters.EthIfName),
		pIPAddr := ADR(Internal.Network.IP),
		Len := SIZEOF(Internal.Network.IP));
	Internal.Fb.ImportOwn();
	Internal.Fb.ExportOwn();
	Internal.Fb.DeleteOwn();
	Internal.Fb.ImportTrusted();
	Internal.Fb.ExportTrusted();
	Internal.Fb.DeleteTrusted();
	Internal.Fb.ImportKey();
	Internal.Fb.ExportKey();
	Internal.Fb.DeleteKey();
	Internal.Fb.ImportCrl();
	Internal.Fb.ExportCrl();
	Internal.Fb.DeleteCrl();
	Internal.Fb.Generate();
	Internal.Fb.OwnDetails();
	Internal.Fb.TrustedDetails();
	Internal.Fb.CrlDetails();
	Internal.Fb.CsrCreate();
	Internal.Fb.CsrExport();
	Internal.Fb.CsrDetails();
	Internal.Fb.CsrDelete();
	Internal.SslBackend(Operation := Internal.ActiveOperation, Index := Internal.Parameters.Index,
		Parameters := Internal.Parameters.Ssl, Status := CertStatus.Ssl);

END_FUNCTION_BLOCK
