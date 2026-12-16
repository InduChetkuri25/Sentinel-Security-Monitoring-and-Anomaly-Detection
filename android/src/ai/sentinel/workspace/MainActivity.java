package ai.sentinel.workspace;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER);
        layout.setPadding(dp(28), dp(28), dp(28), dp(28));
        layout.setBackgroundColor(Color.rgb(246, 248, 252));

        ImageView logo = new ImageView(this);
        logo.setImageResource(getResources().getIdentifier("sentinel_icon", "drawable", getPackageName()));
        layout.addView(logo, new LinearLayout.LayoutParams(dp(64), dp(64)));

        TextView title = new TextView(this);
        title.setText("Sentinel");
        title.setTextSize(30);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(Color.rgb(25, 40, 64));
        title.setPadding(0, dp(16), 0, dp(6));
        layout.addView(title);

        TextView description = new TextView(this);
        description.setText("Open your security operations workspace in your browser.");
        description.setGravity(Gravity.CENTER);
        description.setTextSize(15);
        description.setTextColor(Color.rgb(65, 84, 112));
        layout.addView(description);

        Button open = new Button(this);
        open.setText("Open workspace");
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-2, dp(52));
        params.topMargin = dp(18);
        layout.addView(open, params);
        open.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                openWorkspace();
            }
        });
        setContentView(layout);
    }

    private void openWorkspace() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(Workspace.URL)));
        } catch (ActivityNotFoundException error) {
            Toast.makeText(this, "Install a browser to open Sentinel.", Toast.LENGTH_LONG).show();
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
