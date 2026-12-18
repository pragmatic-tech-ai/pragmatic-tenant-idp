import type { IdpRealm } from './idp-realm.js';
import type { RealmConfiguration } from './realm-configuration-reader.js';
import type { RealmSourceConfigurator } from './realm-source-configurator.js';
import { RealmSettings } from './realm-settings.js';
import type { SqlIdpRealmCatalogue } from './sql-idp-realm-catalogue.js';
import type { RealmSourceKind } from './tenant-idp-options.js';

/** Thrown when a realm id is reserved or malformed. */
export class ReservedRealmError extends Error
{
    private static readonly MessagePrefix = 'Reserved or invalid realm id: ';
    private static readonly ErrorName = 'ReservedRealmError';
    private static readonly MaxKeyChars = 64;

    public constructor(key: string)
    {
        super(ReservedRealmError.MessagePrefix + JSON.stringify(key.slice(0, ReservedRealmError.MaxKeyChars)));
        this.name = ReservedRealmError.ErrorName;
    }
}

/** Thrown when a realm's sources come from a configuration file (the platform's), so the runtime API must not change them. */
export class FileConfiguredRealmError extends Error
{
    private static readonly MessagePrefix = 'the realm is configured by a file and its sources cannot be changed at runtime: ';
    private static readonly ErrorName = 'FileConfiguredRealmError';

    public constructor(realmId: string)
    {
        super(FileConfiguredRealmError.MessagePrefix + realmId);
        this.name = FileConfiguredRealmError.ErrorName;
    }
}

/** Opens a realm from its settings (its issuer, stores and sources). */
export interface IRealmOpener
{
    Open(settings: RealmSettings): Promise<IdpRealm>;
}

/**
 * The realms the service serves, by id: every realm of the catalogue (the admin API created them) and every realm a
 * configuration names (recorded in the catalogue at start). A realm's settings are its configuration's, or the defaults
 * (local accounts only) when it has none. Realm ids follow the configuration scope's rule (letters, digits, `.`, `_`,
 * `-`, starting with a letter or digit), so `_admin` and `_login` can never be realms.
 */
export class IdpRealmSet
{
    private static readonly ValidId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

    private readonly realms = new Map<string, IdpRealm>();
    private readonly pending = new Map<string, Promise<IdpRealm>>();

    private constructor(
        private readonly opener: IRealmOpener,
        private readonly catalogue: SqlIdpRealmCatalogue,
        private readonly configured: ReadonlyMap<string, RealmConfiguration>,
        private readonly runtime: RealmSourceConfigurator)
    {
    }

    /** Every catalogued and configured realm, opened. A configured realm is recorded in the catalogue. */
    public static async Open(opener: IRealmOpener, catalogue: SqlIdpRealmCatalogue, configurations: readonly RealmConfiguration[], runtime: RealmSourceConfigurator): Promise<IdpRealmSet>
    {
        const configured = new Map(configurations.map(configuration => [configuration.RealmId, configuration]));
        const set = new IdpRealmSet(opener, catalogue, configured, runtime);
        const names = new Map<string, string>();
        for (const entry of await catalogue.Entries())
        {
            names.set(entry.RealmId, entry.DisplayName);
        }
        for (const configuration of configurations)
        {
            if (!IdpRealmSet.IsValidId(configuration.RealmId))
            {
                throw new ReservedRealmError(configuration.RealmId);
            }
            const name = configuration.DisplayName ?? names.get(configuration.RealmId) ?? configuration.RealmId;
            if (names.get(configuration.RealmId) !== name)
            {
                await catalogue.Record(configuration.RealmId, name);
                names.set(configuration.RealmId, name);
            }
        }
        for (const [realmId, displayName] of names)
        {
            set.realms.set(realmId, await opener.Open(await set.SettingsOf(realmId, displayName)));
        }
        return set;
    }

    public static IsValidId(id: string): boolean
    {
        return IdpRealmSet.ValidId.test(id);
    }

    public For(realmId: string): IdpRealm | undefined
    {
        return this.realms.get(realmId);
    }

    public All(): readonly IdpRealm[]
    {
        return [...this.realms.values()];
    }

    /** The realm, created (and catalogued) when absent. Idempotent; concurrent calls share one creation. */
    public async EnsureRealm(realmId: string, displayName: string): Promise<IdpRealm>
    {
        if (!IdpRealmSet.IsValidId(realmId))
        {
            throw new ReservedRealmError(realmId);
        }
        const existing = this.realms.get(realmId);
        if (existing !== undefined)
        {
            return existing;
        }
        const inFlight = this.pending.get(realmId);
        if (inFlight !== undefined)
        {
            return inFlight;
        }
        const creation = this.Create(realmId, displayName);
        this.pending.set(realmId, creation);
        try
        {
            return await creation;
        }
        finally
        {
            this.pending.delete(realmId);
        }
    }

    private async Create(realmId: string, displayName: string): Promise<IdpRealm>
    {
        await this.catalogue.Record(realmId, displayName);
        const realm = await this.opener.Open(await this.SettingsOf(realmId, displayName));
        this.realms.set(realmId, realm);
        return realm;
    }

    /**
     * Sets a source's settings on an open realm live (no restart), persists them, and reopens the realm on the new
     * settings. A realm whose sources come from a configuration file is the platform's: it is refused
     * (FileConfiguredRealmError). An unknown realm, or settings that do not validate, throw before anything is persisted.
     */
    public async ConfigureSource(realmId: string, kind: RealmSourceKind, settings: Record<string, unknown>): Promise<IdpRealm>
    {
        return await this.Reopen(realmId, displayName => this.runtime.ConfigureSource(realmId, displayName, kind, settings));
    }

    /** Removes a source from an open realm live, persists, and reopens; refuses a file-configured realm as ConfigureSource does. */
    public async RemoveSource(realmId: string, kind: RealmSourceKind): Promise<IdpRealm>
    {
        return await this.Reopen(realmId, displayName => this.runtime.RemoveSource(realmId, displayName, kind));
    }

    private async Reopen(realmId: string, settingsOf: (displayName: string) => Promise<RealmSettings>): Promise<IdpRealm>
    {
        const realm = this.realms.get(realmId);
        if (realm === undefined)
        {
            throw new ReservedRealmError(realmId);
        }
        if (this.configured.has(realmId))
        {
            throw new FileConfiguredRealmError(realmId);
        }
        const reopened = await this.opener.Open(await settingsOf(realm.DisplayName));
        this.realms.set(realmId, reopened);
        return reopened;
    }

    private async SettingsOf(realmId: string, displayName: string): Promise<RealmSettings>
    {
        const configuration = this.configured.get(realmId);
        if (configuration !== undefined)
        {
            return RealmSettings.From(realmId, displayName, configuration.Configuration);
        }
        return (await this.runtime.SettingsOf(realmId, displayName)) ?? RealmSettings.Default(realmId, displayName);
    }
}
