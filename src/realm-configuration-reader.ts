import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { ConfigurationValidator, type ComponentDescriptor } from '@pragmatic-tech-ai/pragmatic-component';
import { AppliedConfigurationCodec, ConfigurationRuntimeReader, ConfigurationStartError, ConfigurationStartReason, DeclaredSourceSecrets, RuntimeConfiguration, type ISecretSelection, type SecretStoreDirectory, type SecretValue } from '@pragmatic-tech-ai/pragmatic-configuration';
import { TenantIdpComponent } from './tenant-idp-component.js';

/** A configuration the validator accepted (what `RuntimeConfiguration` is built from); its type is not exported by name. */
type ValidatedConfiguration = NonNullable<ReturnType<ConfigurationValidator['Validate']>['Configuration']>;

/** The secrets home a realm's references resolve through (its `realm` and `file` stores). */
export interface IRealmSecretsHome
{
    DirectoryFor(realm: string): Promise<SecretStoreDirectory>;
}

/** One realm's configuration as read at start: the realm, the display name the bootstrap file may give, the settings. */
export class RealmConfiguration
{
    public constructor(
        public readonly RealmId: string,
        public readonly DisplayName: string | undefined,
        public readonly Configuration: RuntimeConfiguration)
    {
        Object.freeze(this);
    }
}

/** The secrets the realm reader resolves: those of the realm's options, never a `core` setting the start step overlays
 *  (DeclaredSourceSecrets), so each secret is resolved by exactly one reader, through the stores that one has. */
export class RealmOptionSecrets implements ISecretSelection
{
    private readonly sourced = new DeclaredSourceSecrets(TenantIdpComponent.Declaration);

    public Resolves(option: string, setting: string): boolean
    {
        return !this.sourced.Resolves(option, setting);
    }
}

/** Two configuration files name the same realm. */
export class DuplicateRealmConfigurationError extends Error
{
    private static readonly ErrorName = 'DuplicateRealmConfigurationError';
    private static readonly Prefix = 'two configuration files name the realm ';

    public constructor(realm: string)
    {
        super(DuplicateRealmConfigurationError.Prefix + realm);
        this.name = DuplicateRealmConfigurationError.ErrorName;
    }
}

/**
 * Reads the realms' configurations at start. The configuration directory holds one applied-configuration file per
 * realm (the `pragmatic-config-pragmatic-tenant-idp` ConfigMap of each realm, or several keys of one); each is read
 * through pragmatic-configuration's `ConfigurationRuntimeReader` (component and descriptor digest checked, document
 * validated, secret references resolved through the realm's secrets home), the realm taken from the applied object. The
 * bootstrap realm file is the platform's path (no tenant admin console authors the central realm): `{ realm,
 * displayName, configuration }`, the document validated against this container's own descriptor. Nothing is logged;
 * errors never carry a secret value.
 */
export class RealmConfigurationReader
{
    private static readonly JsonSuffix = '.json';
    private static readonly NotFound = 'ENOENT';
    private static readonly Utf8 = 'utf8';
    private static readonly RealmField = 'realm';
    private static readonly DisplayNameField = 'displayName';
    private static readonly ConfigurationField = 'configuration';
    private static readonly BootstrapVersion = 0;
    private static readonly WhereSeparator = '.';
    private static readonly NoRealm = '';
    private static readonly ErrorSeparator = '; ';
    private static readonly MalformedBootstrap = 'the bootstrap realm file must be { realm, displayName?, configuration }: ';
    private static readonly InvalidBootstrap = 'the bootstrap realm configuration does not validate: ';
    private static readonly UnreadableBootstrap = 'cannot read the bootstrap realm file ';
    private static readonly InvalidDocument = 'the realm configuration document does not validate: ';

    private readonly selection = new RealmOptionSecrets();

    public constructor(private readonly descriptor: ComponentDescriptor, private readonly secrets: IRealmSecretsHome)
    {
    }

    /** Every realm configuration in `directory` (none when it does not exist), in file-name order. */
    public async ReadDirectory(directory: string): Promise<readonly RealmConfiguration[]>
    {
        let names: string[];
        try
        {
            names = (await readdir(directory, { withFileTypes: true }))
                .filter(entry => (entry.isFile() || entry.isSymbolicLink()) && entry.name.endsWith(RealmConfigurationReader.JsonSuffix))
                .map(entry => entry.name)
                .sort();
        }
        catch (err)
        {
            if ((err as NodeJS.ErrnoException).code === RealmConfigurationReader.NotFound)
            {
                return [];
            }
            throw err;
        }
        const realms: RealmConfiguration[] = [];
        for (const name of names)
        {
            realms.push(await this.ReadApplied(join(directory, name)));
        }
        return RealmConfigurationReader.Unique(realms);
    }

    /** One applied-configuration file. */
    public async ReadApplied(path: string): Promise<RealmConfiguration>
    {
        let realm: string;
        try
        {
            realm = AppliedConfigurationCodec.Decode(await readFile(path, RealmConfigurationReader.Utf8)).Realm;
        }
        catch
        {
            // The reader reports the file's fault (missing, unreadable, malformed) in its own words.
            realm = RealmConfigurationReader.NoRealm;
        }
        const reader = new ConfigurationRuntimeReader(this.descriptor, await this.secrets.DirectoryFor(realm), false, this.selection);
        return new RealmConfiguration(realm, undefined, await reader.Read(path));
    }

    /** The bootstrap realm file. */
    public async ReadBootstrap(path: string): Promise<RealmConfiguration>
    {
        const R = RealmConfigurationReader;
        let parsed: unknown;
        try
        {
            parsed = JSON.parse(await readFile(path, R.Utf8));
        }
        catch (err)
        {
            throw new ConfigurationStartError(ConfigurationStartReason.Unreadable, R.UnreadableBootstrap + path + R.ErrorSeparator + String((err as NodeJS.ErrnoException).code ?? (err as Error).name));
        }
        const fields = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : undefined;
        const realm = fields?.[R.RealmField];
        const displayName = fields?.[R.DisplayNameField];
        if (fields === undefined || typeof realm !== 'string' || realm === R.NoRealm || (displayName !== undefined && typeof displayName !== 'string'))
        {
            throw new ConfigurationStartError(ConfigurationStartReason.Malformed, R.MalformedBootstrap + path);
        }
        const validation = new ConfigurationValidator(this.descriptor).Validate(fields[R.ConfigurationField]);
        if (validation.Configuration === undefined)
        {
            throw new ConfigurationStartError(ConfigurationStartReason.Invalid, R.InvalidBootstrap + validation.Errors.map(error => error.toString()).join(R.ErrorSeparator));
        }
        const configuration = await this.BuildConfiguration(realm, validation.Configuration);
        return new RealmConfiguration(realm, displayName === R.NoRealm ? undefined : displayName, configuration);
    }

    /**
     * A realm configuration from an in-memory options document (the admin API's runtime source configuration), validated
     * against this container's descriptor and with its secret references resolved through the realm's secrets home, like
     * the bootstrap file. A document that does not validate fails closed (ConfigurationStartError, reason Invalid).
     */
    public async ReadDocument(realm: string, displayName: string | undefined, document: unknown): Promise<RealmConfiguration>
    {
        const R = RealmConfigurationReader;
        const validation = new ConfigurationValidator(this.descriptor).Validate(document);
        if (validation.Configuration === undefined)
        {
            throw new ConfigurationStartError(ConfigurationStartReason.Invalid, R.InvalidDocument + validation.Errors.map(error => error.toString()).join(R.ErrorSeparator));
        }
        return new RealmConfiguration(realm, displayName, await this.BuildConfiguration(realm, validation.Configuration));
    }

    /** Resolves a validated configuration's secret references through the realm's secrets home and builds its runtime
     *  configuration (the realm-option secrets only; a `core` setting is the start step's, resolved once by one reader). */
    private async BuildConfiguration(realm: string, validated: ValidatedConfiguration): Promise<RuntimeConfiguration>
    {
        const R = RealmConfigurationReader;
        const directory = await this.secrets.DirectoryFor(realm);
        const secrets = new Map<string, SecretValue>();
        for (const secret of validated.SecretReferences())
        {
            if (!this.selection.Resolves(secret.Option, secret.Setting)) continue;
            const where = secret.Option + R.WhereSeparator + secret.Setting;
            secrets.set(RuntimeConfiguration.SecretKey(secret.Option, secret.Setting), await directory.Resolve(secret.Reference, where));
        }
        return new RuntimeConfiguration(R.BootstrapVersion, this.descriptor.Version, this.descriptor.ContentDigest(), validated, secrets);
    }

    /** The realms of `configurations`, refusing one named twice. */
    public static Unique(configurations: readonly RealmConfiguration[]): readonly RealmConfiguration[]
    {
        const seen = new Set<string>();
        for (const configuration of configurations)
        {
            if (seen.has(configuration.RealmId))
            {
                throw new DuplicateRealmConfigurationError(configuration.RealmId);
            }
            seen.add(configuration.RealmId);
        }
        return configurations;
    }
}
