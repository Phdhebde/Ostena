-- Destroys the authority: the targets must trust another one afterwards.
-- The sheets of type `ssh-certificate`, and the agents whose addresses were
-- given, are unknown to a former version, which shows them as altered.
DELETE FROM secret_account WHERE kind <> 1;
ALTER TABLE secret_account DROP CONSTRAINT secret_account_pkey;
ALTER TABLE secret_account DROP COLUMN kind;
ALTER TABLE secret_account ADD PRIMARY KEY (resource, account);
DROP TABLE ssh_authority;
