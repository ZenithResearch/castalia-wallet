import SwiftUI

@main
struct MembershipApp: App {
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        Text("Castalia").font(.largeTitle.bold())
                        Text("Membership in Safari").font(.title2)
                        Text("This extension opens the existing Castalia Web wallet and Directory. It does not create, import or connect a wallet identity.")
                        Text("Enable the extension").font(.headline)
                        Text("Open Settings → Apps → Safari → Extensions → Castalia Membership. On iOS 17, open Settings → Safari → Extensions. Enable it, then open Castalia Membership from Safari’s extensions menu.")
                        Text("Continue with your existing Wallet in My Castalia. This handoff cannot verify that identity. If My Castalia does not recognize your intended Member ID, stop. Do not create a replacement Wallet or register again from this handoff. Membership requires explicit informed consent in My Castalia to the public, permanent linkage of your public keys, founding account and Member ID. Opening this page is not that consent. Profile publication is deferred; names and profiles remain private unless separately published under an approved policy. Any signing requires separate approval there. Anyone can browse, search and verify the public Directory and signed history. No login, Wallet, invitation or viewer code is required. Directory access does not grant admission or permission to publish.")
                        Link("Open My Castalia", destination: URL(string: "https://castalia.zenith-research.ca/my-castalia")!)
                        Link("Open Directory", destination: URL(string: "https://castalia.zenith-research.ca/directory")!)
                        Text("No membership status is checked here. No signing keys or wallet data are collected by this app.")
                            .font(.footnote)
                    }.padding(24)
                }.navigationTitle("Castalia Membership")
            }
        }
    }
}
