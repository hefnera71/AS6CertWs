(* CertWsLib library: embedded ArSsl executor for SSL-configuration operations 80..84.
   ArSsl has no edit function block, so operation 83 validates the new settings with a temporary
   configuration (CERTWS_SSL_VALIDATION_NAME) before it deletes and recreates the target configuration.
   Not approved for production without a security review. *)
FUNCTION_BLOCK CertWsSslBackend

	R_TRIG_execute.CLK := Execute;
	R_TRIG_execute();

	IF NOT Execute AND ((Internal.Step = CERTSSL_STEP_DONE) OR (Internal.Step = CERTSSL_STEP_ERROR)) THEN
		Internal.Step := CERTSSL_STEP_IDLE;
		Done := FALSE;
		Error := FALSE;
	END_IF;

	CASE Internal.Step OF
		CERTSSL_STEP_IDLE:
			Internal.Fb.CreateCfg.Execute := FALSE;
			Internal.Fb.DeleteCfg.Execute := FALSE;
			Internal.Fb.GetCfgDetails.Execute := FALSE;
			Internal.Fb.GetCertificate.Execute := FALSE;
			Internal.Fb.GetCrl.Execute := FALSE;
			Internal.Fb.GetCipher.Execute := FALSE;
			IF R_TRIG_execute.Q THEN
				Done := FALSE;
				Error := FALSE;
				StatusID := 0;
				Reason := '';
				brsmemset(ADR(Status), 0, SIZEOF(Status));
				brsmemset(ADR(Internal.Configuration), 0, SIZEOF(Internal.Configuration));
				Internal.Operation := Operation;
				Internal.Index := 0;
				Internal.Count := 0;
				Internal.TrustedCount := 0;
				Internal.CrlCount := 0;
				CASE Operation OF
					CERT_OP_SSL_LIST:
						Internal.Step := CERTSSL_STEP_LIST;
					CERT_OP_SSL_GET_DETAILS:
						Internal.Index := Index;
						Internal.Step := CERTSSL_STEP_DETAILS;
					CERT_OP_SSL_CREATE:
						Internal.Step := CERTSSL_STEP_MERGE;
					CERT_OP_SSL_MODIFY:
						IF Parameters.ConfigName = '' THEN
							Reason := 'SslConfigName is required';
							Internal.Step := CERTSSL_STEP_ERROR;
						ELSE
							Internal.Step := CERTSSL_STEP_DETAILS;
						END_IF;
					CERT_OP_SSL_DELETE:
						Internal.Step := CERTSSL_STEP_DELETE;
				ELSE
					Reason := 'Unsupported SSL-configuration operation';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_CASE;
			END_IF;

		CERTSSL_STEP_LIST:
			Internal.Fb.GetCfgDetails.Name := '';
			Internal.Fb.GetCfgDetails.Index := Internal.Index;
			Internal.Fb.GetCfgDetails.Execute := TRUE;
			IF Internal.Fb.GetCfgDetails.Done THEN
				Internal.Fb.GetCfgDetails.Execute := FALSE;
				IF Status.ConfigCount < CERTWS_SSL_MAX_CONFIGS THEN
					Status.ConfigNames[Status.ConfigCount] := Internal.Fb.GetCfgDetails.Details.Name;
				ELSE
					Status.Truncated := TRUE;
				END_IF;
				Status.ConfigCount := Status.ConfigCount + 1;
				Internal.Index := Internal.Index + 1;
				IF Internal.Index >= CERTWS_SSL_MAX_SCAN THEN
					Status.Truncated := TRUE;
					Internal.Step := CERTSSL_STEP_DONE;
				END_IF;
			ELSIF Internal.Fb.GetCfgDetails.Error THEN
				Internal.Fb.GetCfgDetails.Execute := FALSE;
				IF (Internal.Fb.GetCfgDetails.StatusID = arSSL_ERR_INDEX_OUT_OF_RANGE) OR (Internal.Fb.GetCfgDetails.StatusID = arSSL_ERR_SSL_CFG_NOT_FOUND) THEN
					Internal.Step := CERTSSL_STEP_DONE;
				ELSE
					StatusID := Internal.Fb.GetCfgDetails.StatusID;
					Reason := 'Listing the SSL configurations failed';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_IF;
			END_IF;

		CERTSSL_STEP_DETAILS:
			Internal.Fb.GetCfgDetails.Name := Parameters.ConfigName;
			Internal.Fb.GetCfgDetails.Index := Internal.Index;
			Internal.Fb.GetCfgDetails.Execute := TRUE;
			IF Internal.Fb.GetCfgDetails.Done THEN
				Internal.Fb.GetCfgDetails.Execute := FALSE;
				Status.Details := Internal.Fb.GetCfgDetails.Details;
				Internal.Index := 0;
				Internal.Count := Status.Details.TrustedCertificateCount;
				IF Internal.Count > CERTWS_SSL_MAX_LIST THEN
					Internal.Count := CERTWS_SSL_MAX_LIST;
					Status.Truncated := TRUE;
				END_IF;
				Internal.Step := CERTSSL_STEP_TRUSTED;
			ELSIF Internal.Fb.GetCfgDetails.Error THEN
				Internal.Fb.GetCfgDetails.Execute := FALSE;
				StatusID := Internal.Fb.GetCfgDetails.StatusID;
				Reason := 'Reading the SSL configuration failed';
				Internal.Step := CERTSSL_STEP_ERROR;
			END_IF;

		CERTSSL_STEP_TRUSTED:
			IF Internal.Index >= Internal.Count THEN
				Status.TrustedCertificatesRead := Internal.Count;
				Internal.Index := 0;
				Internal.Count := Status.Details.CRLCount;
				IF Internal.Count > CERTWS_SSL_MAX_LIST THEN
					Internal.Count := CERTWS_SSL_MAX_LIST;
					Status.Truncated := TRUE;
				END_IF;
				Internal.Step := CERTSSL_STEP_CRL;
			ELSE
				Internal.Fb.GetCertificate.Name := Status.Details.Name;
				Internal.Fb.GetCertificate.Index := Internal.Index;
				Internal.Fb.GetCertificate.Execute := TRUE;
				IF Internal.Fb.GetCertificate.Done THEN
					Internal.Fb.GetCertificate.Execute := FALSE;
					Status.TrustedCertificates[Internal.Index] := Internal.Fb.GetCertificate.TrustedCertificate;
					Internal.Index := Internal.Index + 1;
				ELSIF Internal.Fb.GetCertificate.Error THEN
					Internal.Fb.GetCertificate.Execute := FALSE;
					StatusID := Internal.Fb.GetCertificate.StatusID;
					Reason := 'Reading a trusted certificate of the SSL configuration failed';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_IF;
			END_IF;

		CERTSSL_STEP_CRL:
			IF Internal.Index >= Internal.Count THEN
				Status.CrlsRead := Internal.Count;
				Internal.Index := 0;
				IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
					Internal.Step := CERTSSL_STEP_MERGE;
				ELSE
					Internal.Count := Status.Details.CipherCount;
					IF Internal.Count > CERTWS_SSL_MAX_CIPHERS THEN
						Internal.Count := CERTWS_SSL_MAX_CIPHERS;
						Status.Truncated := TRUE;
					END_IF;
					Internal.Step := CERTSSL_STEP_CIPHER;
				END_IF;
			ELSE
				Internal.Fb.GetCrl.Name := Status.Details.Name;
				Internal.Fb.GetCrl.Index := Internal.Index;
				Internal.Fb.GetCrl.Execute := TRUE;
				IF Internal.Fb.GetCrl.Done THEN
					Internal.Fb.GetCrl.Execute := FALSE;
					Status.Crls[Internal.Index] := Internal.Fb.GetCrl.CRL;
					Internal.Index := Internal.Index + 1;
				ELSIF Internal.Fb.GetCrl.Error THEN
					Internal.Fb.GetCrl.Execute := FALSE;
					StatusID := Internal.Fb.GetCrl.StatusID;
					Reason := 'Reading a CRL of the SSL configuration failed';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_IF;
			END_IF;

		CERTSSL_STEP_CIPHER:
			IF Internal.Index >= Internal.Count THEN
				Status.CiphersRead := Internal.Count;
				Internal.Step := CERTSSL_STEP_DONE;
			ELSE
				Internal.Fb.GetCipher.Name := Status.Details.Name;
				Internal.Fb.GetCipher.Index := Internal.Index;
				Internal.Fb.GetCipher.Execute := TRUE;
				IF Internal.Fb.GetCipher.Done THEN
					Internal.Fb.GetCipher.Execute := FALSE;
					Status.Ciphers[Internal.Index] := Internal.Fb.GetCipher.Cipher;
					Internal.Index := Internal.Index + 1;
				ELSIF Internal.Fb.GetCipher.Error THEN
					Internal.Fb.GetCipher.Execute := FALSE;
					StatusID := Internal.Fb.GetCipher.StatusID;
					Reason := 'Reading a cipher of the SSL configuration failed';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_IF;
			END_IF;

		CERTSSL_STEP_MERGE:
			(* Build the ArSslCfgType for create, or merge the modify request with the configuration read before. *)
			Internal.Configuration.OwnCertificate.Certificate := Parameters.OwnCertificate;
			Internal.Configuration.OwnCertificate.PrivateKey := Parameters.PrivateKeyName;
			Internal.Configuration.OwnCertificate.Password := Parameters.PrivateKeyPassword;
			IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
				IF Parameters.OwnCertificate = '' THEN
					Internal.Configuration.OwnCertificate.Certificate := Status.Details.OwnCertificate.Certificate;
				END_IF;
				IF Parameters.PrivateKeyName = '' THEN
					Internal.Configuration.OwnCertificate.PrivateKey := Status.Details.OwnCertificate.PrivateKey;
				END_IF;
			END_IF;
			CASE Parameters.SslVersion OF
				1: Internal.Configuration.SslVersion := arSSL_TLS_1_2;
				2: Internal.Configuration.SslVersion := arSSL_TLS_1_3;
			ELSE
				IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
					Internal.Configuration.SslVersion := Status.Details.SslVersion;
				ELSE
					Internal.Configuration.SslVersion := arSSL_TLS_1_2;
				END_IF;
			END_CASE;

			IF (Internal.Operation = CERT_OP_SSL_MODIFY) AND (Parameters.TrustedCertificates = '') THEN
				IF Status.Details.TrustedCertificateCount > CERTWS_SSL_MAX_LIST THEN
					Reason := 'Existing configuration has more than 16 trusted certificates; pass trustedCertificates';
				ELSE
					brsmemcpy(ADR(Internal.TrustedList), ADR(Status.TrustedCertificates), SIZEOF(Internal.TrustedList));
					Internal.TrustedCount := Status.TrustedCertificatesRead;
				END_IF;
			ELSIF Parameters.TrustedCertificates = '-' THEN
				Internal.TrustedCount := 0;
			ELSE
				ListResult := CertWsSplitList(ADR(Parameters.TrustedCertificates), ADR(Internal.TrustedList), CERTWS_SSL_MAX_LIST);
				IF ListResult < 0 THEN
					Reason := 'trustedCertificates must list at most 16 non-empty names of up to 255 bytes';
				ELSE
					Internal.TrustedCount := DINT_TO_UDINT(ListResult);
				END_IF;
			END_IF;

			IF (Internal.Operation = CERT_OP_SSL_MODIFY) AND (Parameters.Crls = '') THEN
				IF Status.Details.CRLCount > CERTWS_SSL_MAX_LIST THEN
					Reason := 'Existing configuration has more than 16 CRLs; pass crls';
				ELSE
					brsmemcpy(ADR(Internal.CrlList), ADR(Status.Crls), SIZEOF(Internal.CrlList));
					Internal.CrlCount := Status.CrlsRead;
				END_IF;
			ELSIF Parameters.Crls = '-' THEN
				Internal.CrlCount := 0;
			ELSE
				ListResult := CertWsSplitList(ADR(Parameters.Crls), ADR(Internal.CrlList), CERTWS_SSL_MAX_LIST);
				IF ListResult < 0 THEN
					Reason := 'crls must list at most 16 non-empty names of up to 255 bytes';
				ELSE
					Internal.CrlCount := DINT_TO_UDINT(ListResult);
				END_IF;
			END_IF;

			IF (Reason = '') AND (Internal.CrlCount > 0) AND (Internal.TrustedCount = 0) THEN
				Reason := 'CRLs require at least one trusted certificate';
			END_IF;
			IF (Reason = '') AND ((Internal.Configuration.OwnCertificate.Certificate = '') OR (Internal.Configuration.OwnCertificate.PrivateKey = '')) THEN
				Reason := 'Own certificate and private-key names are required';
			END_IF;

			Internal.Configuration.TrustedCertificateCount := Internal.TrustedCount;
			Internal.Configuration.TrustedCertificates := 0;
			IF Internal.TrustedCount > 0 THEN
				Internal.Configuration.TrustedCertificates := ADR(Internal.TrustedList);
			END_IF;
			Internal.Configuration.CRLCount := Internal.CrlCount;
			Internal.Configuration.CRLs := 0;
			IF Internal.CrlCount > 0 THEN
				Internal.Configuration.CRLs := ADR(Internal.CrlList);
			END_IF;

			IF Reason <> '' THEN
				Internal.Step := CERTSSL_STEP_ERROR;
			ELSIF Internal.Operation = CERT_OP_SSL_MODIFY THEN
				Internal.Step := CERTSSL_STEP_CLEAN_TEMP;
			ELSE
				Internal.Step := CERTSSL_STEP_CREATE;
			END_IF;

		CERTSSL_STEP_CLEAN_TEMP:
			Internal.Fb.DeleteCfg.Name := CERTWS_SSL_VALIDATION_NAME;
			Internal.Fb.DeleteCfg.Execute := TRUE;
			IF Internal.Fb.DeleteCfg.Done THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				Internal.Step := CERTSSL_STEP_CREATE_TEMP;
			ELSIF Internal.Fb.DeleteCfg.Error THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				IF Internal.Fb.DeleteCfg.StatusID = arSSL_ERR_SSL_CFG_NOT_FOUND THEN
					Internal.Step := CERTSSL_STEP_CREATE_TEMP;
				ELSE
					StatusID := Internal.Fb.DeleteCfg.StatusID;
					Reason := 'Removing a stale validation configuration failed; nothing was changed';
					Internal.Step := CERTSSL_STEP_ERROR;
				END_IF;
			END_IF;

		CERTSSL_STEP_CREATE_TEMP:
			Internal.Fb.CreateCfg.Name := CERTWS_SSL_VALIDATION_NAME;
			Internal.Fb.CreateCfg.Configuration := Internal.Configuration;
			Internal.Fb.CreateCfg.Execute := TRUE;
			IF Internal.Fb.CreateCfg.Done THEN
				Internal.Fb.CreateCfg.Execute := FALSE;
				Internal.Step := CERTSSL_STEP_DELETE_TEMP;
			ELSIF Internal.Fb.CreateCfg.Error THEN
				Internal.Fb.CreateCfg.Execute := FALSE;
				StatusID := Internal.Fb.CreateCfg.StatusID;
				Reason := 'The new settings were rejected; the existing configuration is unchanged';
				Internal.Step := CERTSSL_STEP_ERROR;
			END_IF;

		CERTSSL_STEP_DELETE_TEMP:
			Internal.Fb.DeleteCfg.Name := CERTWS_SSL_VALIDATION_NAME;
			Internal.Fb.DeleteCfg.Execute := TRUE;
			IF Internal.Fb.DeleteCfg.Done THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				Internal.Step := CERTSSL_STEP_DELETE;
			ELSIF Internal.Fb.DeleteCfg.Error THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				StatusID := Internal.Fb.DeleteCfg.StatusID;
				Reason := 'Removing the validation configuration failed; the existing configuration is unchanged';
				Internal.Step := CERTSSL_STEP_ERROR;
			END_IF;

		CERTSSL_STEP_DELETE:
			Internal.Fb.DeleteCfg.Name := Parameters.ConfigName;
			Internal.Fb.DeleteCfg.Execute := TRUE;
			IF Internal.Fb.DeleteCfg.Done THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
					Internal.Step := CERTSSL_STEP_CREATE;
				ELSE
					Internal.Step := CERTSSL_STEP_DONE;
				END_IF;
			ELSIF Internal.Fb.DeleteCfg.Error THEN
				Internal.Fb.DeleteCfg.Execute := FALSE;
				StatusID := Internal.Fb.DeleteCfg.StatusID;
				IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
					Reason := 'Deleting the existing configuration failed; it is unchanged';
				END_IF;
				Internal.Step := CERTSSL_STEP_ERROR;
			END_IF;

		CERTSSL_STEP_CREATE:
			Internal.Fb.CreateCfg.Name := Parameters.ConfigName;
			Internal.Fb.CreateCfg.Configuration := Internal.Configuration;
			Internal.Fb.CreateCfg.Execute := TRUE;
			IF Internal.Fb.CreateCfg.Done THEN
				Internal.Fb.CreateCfg.Execute := FALSE;
				Internal.Step := CERTSSL_STEP_DONE;
			ELSIF Internal.Fb.CreateCfg.Error THEN
				Internal.Fb.CreateCfg.Execute := FALSE;
				StatusID := Internal.Fb.CreateCfg.StatusID;
				IF Internal.Operation = CERT_OP_SSL_MODIFY THEN
					Reason := 'The old configuration was deleted, but creating its replacement failed';
				END_IF;
				Internal.Step := CERTSSL_STEP_ERROR;
			END_IF;

		CERTSSL_STEP_DONE:
			Done := TRUE;

		CERTSSL_STEP_ERROR:
			Error := TRUE;
	END_CASE;

	IF (Internal.Step = CERTSSL_STEP_DONE) OR (Internal.Step = CERTSSL_STEP_ERROR) THEN
		(* Do not keep the private-key password longer than needed. *)
		brsmemset(ADR(Internal.Configuration.OwnCertificate.Password), 0, SIZEOF(Internal.Configuration.OwnCertificate.Password));
		brsmemset(ADR(Internal.Fb.CreateCfg.Configuration.OwnCertificate.Password), 0, SIZEOF(Internal.Fb.CreateCfg.Configuration.OwnCertificate.Password));
	END_IF;
	Busy := (Internal.Step <> CERTSSL_STEP_IDLE) AND (Internal.Step <> CERTSSL_STEP_DONE) AND (Internal.Step <> CERTSSL_STEP_ERROR);

	Internal.Fb.CreateCfg();
	Internal.Fb.DeleteCfg();
	Internal.Fb.GetCfgDetails();
	Internal.Fb.GetCertificate();
	Internal.Fb.GetCrl();
	Internal.Fb.GetCipher();

END_FUNCTION_BLOCK
